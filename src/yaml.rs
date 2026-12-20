use crate::mask;
use serde::Deserialize;
use serde_yaml_ng::{Deserializer, Value};

pub fn process_yaml(input: &str) -> Result<String, serde_yaml_ng::Error> {
    let mut rendered_docs = Vec::new();

    for document in Deserializer::from_str(input) {
        let mut value = Value::deserialize(document)?;
        let is_k8s_secret = is_k8s_secret_doc(&value);
        mask_value(&mut value, None, false, false, is_k8s_secret);
        let doc_str = serde_yaml_ng::to_string(&value)?;
        rendered_docs.push(doc_str.trim_end_matches('\n').to_string());
    }

    if rendered_docs.is_empty() {
        return Ok(String::new());
    }

    let mut out = rendered_docs.join("\n---\n");
    out.push('\n');
    Ok(out)
}

fn is_k8s_secret_doc(doc: &Value) -> bool {
    let Value::Mapping(map) = doc else {
        return false;
    };
    map.iter()
        .any(|(k, v)| k.as_str() == Some("kind") && v.as_str() == Some("Secret"))
}

fn mask_value(
    value: &mut Value,
    current_key: Option<&str>,
    in_secret_container_item: bool,
    in_k8s_secret_data: bool,
    is_k8s_secret_root: bool,
) {
    match value {
        Value::String(s) => {
            if in_k8s_secret_data || (in_secret_container_item && current_key == Some("value")) {
                *s = mask::mask_secret_field(s);
            } else if let Some(key) = current_key {
                *s = mask::mask_value_for_key(key, s);
            } else {
                *s = mask::mask_string(s);
            }
        }
        Value::Mapping(map) => {
            for (k, v) in map.iter_mut() {
                let key_str = k.as_str();
                let child_k8s_secret_data = in_k8s_secret_data
                    || (is_k8s_secret_root && matches!(key_str, Some("data" | "stringData")));

                match v {
                    Value::String(_) => {
                        mask_value(
                            v,
                            key_str,
                            in_secret_container_item,
                            child_k8s_secret_data,
                            false,
                        );
                    }
                    Value::Mapping(_) | Value::Sequence(_) => {
                        let child_is_container =
                            key_str.is_some_and(mask::is_secret_container_key);
                        mask_value(v, key_str, child_is_container, child_k8s_secret_data, false);
                    }
                    Value::Tagged(_) => {
                        mask_value(
                            v,
                            key_str,
                            in_secret_container_item,
                            child_k8s_secret_data,
                            false,
                        );
                    }
                    Value::Null | Value::Bool(_) | Value::Number(_) => {}
                }
            }
        }
        Value::Sequence(seq) => {
            for item in seq.iter_mut() {
                let item_in_container = matches!(item, Value::Mapping(_))
                    && (in_secret_container_item
                        || current_key.is_some_and(mask::is_secret_container_key));
                mask_value(
                    item,
                    current_key,
                    item_in_container,
                    in_k8s_secret_data,
                    false,
                );
            }
        }
        Value::Tagged(tagged) => {
            mask_value(
                &mut tagged.value,
                current_key,
                in_secret_container_item,
                in_k8s_secret_data,
                false,
            );
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_docs(s: &str) -> Vec<Value> {
        Deserializer::from_str(s)
            .map(|d| Value::deserialize(d).expect("valid yaml"))
            .collect()
    }

    #[test]
    fn round_trip_multi_doc_preserves_structure_and_order() {
        let input = r#"
# first doc
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
data:
  empty_str: ""
  nothing: null
  empty_obj: {}
  empty_list: []
  123: numeric-key
---
# second doc
apiVersion: v1
kind: Secret
metadata:
  name: app-secret
data:
  db_pass: c3VwZXJTZWNyZXQ=
stringData:
  api_token: plain-secret
  ref_val: $(FromPipeline)
"#;
        let out = process_yaml(input).expect("process yaml");
        assert!(!out.contains("# first doc"));
        assert!(!out.contains("# second doc"));
        assert!(out.contains("---"));

        let docs = parse_docs(&out);
        assert_eq!(docs.len(), 2);

        // ConfigMap key order & nulls/empties/non-string key preserved
        let cm_data = docs[0]["data"].as_mapping().unwrap();
        let keys: Vec<_> = cm_data.keys().collect();
        assert_eq!(keys.len(), 5);
        assert_eq!(keys[0].as_str(), Some("empty_str"));
        assert_eq!(cm_data.get("empty_str").unwrap().as_str(), Some(""));
        assert!(cm_data.get("nothing").unwrap().is_null());
        assert_eq!(cm_data.get("empty_obj").unwrap().as_mapping().unwrap().len(), 0);
        assert_eq!(cm_data.get("empty_list").unwrap().as_sequence().unwrap().len(), 0);
        assert_eq!(cm_data.get(Value::from(123)).unwrap().as_str(), Some("numeric-key"));

        // Secret data & stringData masked, reference preserved
        assert_eq!(docs[1]["data"]["db_pass"].as_str(), Some("<REDACTED>"));
        assert_eq!(docs[1]["stringData"]["api_token"].as_str(), Some("<REDACTED>"));
        assert_eq!(
            docs[1]["stringData"]["ref_val"].as_str(),
            Some("$(FromPipeline)")
        );

        // Re-processing output yields identical values
        let reparsed = parse_docs(&process_yaml(&out).expect("re-process yaml"));
        assert_eq!(docs, reparsed);
    }

    #[test]
    fn preserves_custom_tag_and_merge_key() {
        let input = r#"
.base: &base
  image: alpine:3.20
job:
  <<: *base
  script:
    - !reference [.setup, script]
  needs: []
"#;
        let out = process_yaml(input).expect("process yaml");
        assert!(out.contains("!reference"));
        assert!(out.contains("<<:"));
        assert!(out.contains("needs: []"));

        let docs = parse_docs(&out);
        let job = docs[0]["job"].as_mapping().unwrap();
        assert!(job.contains_key("<<"));
        let first_script = &job.get("script").unwrap().as_sequence().unwrap()[0];
        assert!(matches!(first_script, Value::Tagged(_)));
    }

    #[test]
    fn masks_container_app_secrets_list() {
        let input = r#"
properties:
  configuration:
    secrets:
      - name: db-password
        value: super-secret-value
      - name: kv-secret
        keyVaultUrl: https://mykv.vault.azure.net/secrets/api
        identity: system
"#;
        let out = process_yaml(input).expect("process yaml");
        let docs = parse_docs(&out);
        let secrets = docs[0]["properties"]["configuration"]["secrets"]
            .as_sequence()
            .unwrap();
        assert_eq!(secrets[0]["name"].as_str(), Some("db-password"));
        assert_eq!(secrets[0]["value"].as_str(), Some("<REDACTED>"));
        assert_eq!(secrets[1]["name"].as_str(), Some("kv-secret"));
        assert_eq!(secrets[1]["identity"].as_str(), Some("system"));
        assert!(secrets[1]["keyVaultUrl"]
            .as_str()
            .unwrap()
            .starts_with("<URL:"));
    }
}
