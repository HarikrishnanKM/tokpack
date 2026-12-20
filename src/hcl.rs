use crate::mask;
use hcl::expr::{Expression, TemplateExpr};
use hcl::format::{Format, Formatter};
use hcl::structure::{Attribute, Block, Body, Structure};
use hcl::template::{Directive, Element, Template};

pub fn process_hcl(input: &str) -> Result<String, hcl::Error> {
    let mut body: Body = hcl::from_str(input)?;
    mask_body(&mut body, false, false);
    render_body(&body, 0)
}

fn mask_body(body: &mut Body, in_secret_block: bool, in_sensitive_var_block: bool) {
    for structure in body.iter_mut() {
        match structure {
            Structure::Attribute(attr) => {
                mask_attribute(attr, in_secret_block, in_sensitive_var_block);
            }
            Structure::Block(block) => {
                mask_block(block);
            }
        }
    }
}

fn mask_block(block: &mut Block) {
    let ident = block.identifier.as_str();
    let is_secret_block = mask::is_secret_container_key(ident);
    let is_sensitive_var = ident == "variable"
        && block
            .body
            .attributes()
            .any(|attr| attr.key.as_str() == "sensitive" && attr.expr == Expression::Bool(true));

    mask_body(&mut block.body, is_secret_block, is_sensitive_var);
}

fn mask_attribute(attr: &mut Attribute, in_secret_block: bool, in_sensitive_var_block: bool) {
    let key = attr.key.as_str();
    let force_secret = (in_secret_block && key == "value")
        || (in_sensitive_var_block && key == "default");
    mask_expr(&mut attr.expr, Some(key), force_secret);
}

fn mask_expr(expr: &mut Expression, key: Option<&str>, force_secret: bool) {
    match expr {
        Expression::String(s) => {
            if force_secret {
                *s = mask::mask_secret_field(s);
            } else if let Some(k) = key {
                *s = mask::mask_value_for_key(k, s);
            } else {
                *s = mask::mask_string(s);
            }
        }
        Expression::TemplateExpr(tpl_expr) => {
            mask_template_expr(tpl_expr, key, force_secret);
        }
        Expression::Array(items) => {
            for item in items.iter_mut() {
                mask_expr(item, key, false);
            }
        }
        Expression::Object(obj) => {
            for (k, v) in obj.iter_mut() {
                let entry_key = match k {
                    hcl::expr::ObjectKey::Identifier(ident) => Some(ident.as_str()),
                    hcl::expr::ObjectKey::Expression(Expression::String(s)) => Some(s.as_str()),
                    _ => None,
                };
                mask_expr(v, entry_key, false);
            }
        }
        // Never visit or alter any other expression type (variables, traversals,
        // function calls, conditionals, operations, for expressions, etc.).
        Expression::Null
        | Expression::Bool(_)
        | Expression::Number(_)
        | Expression::Variable(_)
        | Expression::Traversal(_)
        | Expression::FuncCall(_)
        | Expression::Parenthesis(_)
        | Expression::Conditional(_)
        | Expression::Operation(_)
        | Expression::ForExpr(_) => {}
        _ => {}
    }
}

fn mask_template_expr(tpl_expr: &mut TemplateExpr, key: Option<&str>, force_secret: bool) {
    let Ok(mut template) = Template::from_expr(tpl_expr) else {
        return;
    };

    let has_dynamic = template
        .elements()
        .iter()
        .any(|el| !matches!(el, Element::Literal(_)));

    if !has_dynamic {
        let combined: String = template
            .elements()
            .iter()
            .filter_map(|el| match el {
                Element::Literal(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        let masked = if force_secret {
            mask::mask_secret_field(&combined)
        } else if let Some(k) = key {
            mask::mask_value_for_key(k, &combined)
        } else {
            mask::mask_string(&combined)
        };
        if masked != combined {
            match tpl_expr {
                TemplateExpr::QuotedString(raw) => *raw = masked,
                TemplateExpr::Heredoc(h) => h.template = masked,
            }
        }
        return;
    }

    let changed = mask_template_literals(&mut template);
    if changed {
        let rendered = template.to_string();
        match tpl_expr {
            TemplateExpr::QuotedString(raw) => *raw = rendered,
            TemplateExpr::Heredoc(h) => h.template = rendered,
        }
    }
}

fn mask_template_literals(template: &mut Template) -> bool {
    let mut changed = false;
    let elements = template.elements_mut();
    let len = elements.len();

    for i in 0..len {
        let next_is_dynamic = i + 1 < len && !matches!(&elements[i + 1], Element::Literal(_));
        match &mut elements[i] {
            Element::Literal(lit) => {
                let masked = mask::mask_template_literal(lit, !next_is_dynamic);
                if masked != *lit {
                    *lit = masked;
                    changed = true;
                }
            }
            Element::Directive(dir) => match dir.as_mut() {
                Directive::If(if_dir) => {
                    if mask_template_literals(&mut if_dir.true_template) {
                        changed = true;
                    }
                    if let Some(false_tpl) = if_dir.false_template.as_mut() {
                        if mask_template_literals(false_tpl) {
                            changed = true;
                        }
                    }
                }
                Directive::For(for_dir) => {
                    if mask_template_literals(&mut for_dir.template) {
                        changed = true;
                    }
                }
            },
            // Never visit or alter interpolated expressions.
            Element::Interpolation(_) => {}
        }
    }

    changed
}

fn render_body(body: &Body, indent: usize) -> Result<String, hcl::Error> {
    let mut out = String::new();
    for structure in body.iter() {
        match structure {
            Structure::Attribute(attr) => {
                write_indent(&mut out, indent);
                out.push_str(attr.key.as_str());
                out.push('=');
                render_expr(&attr.expr, &mut out)?;
                out.push('\n');
            }
            Structure::Block(block) => {
                write_indent(&mut out, indent);
                out.push_str(block.identifier.as_str());
                for label in &block.labels {
                    out.push(' ');
                    out.push_str(&format_compact_hcl(label)?);
                }
                if block.body.0.is_empty() {
                    out.push_str("{}\n");
                } else {
                    out.push_str("{\n");
                    out.push_str(&render_body(&block.body, indent + 1)?);
                    write_indent(&mut out, indent);
                    out.push_str("}\n");
                }
            }
        }
    }
    Ok(out)
}

fn render_expr(expr: &Expression, out: &mut String) -> Result<(), hcl::Error> {
    match expr {
        Expression::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                render_expr(item, out)?;
            }
            out.push(']');
            Ok(())
        }
        Expression::Object(obj) => {
            out.push('{');
            for (i, (k, v)) in obj.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&format_compact_hcl(k)?);
                out.push('=');
                render_expr(v, out)?;
            }
            out.push('}');
            Ok(())
        }
        Expression::Parenthesis(inner) => {
            out.push('(');
            render_expr(inner, out)?;
            out.push(')');
            Ok(())
        }
        other => {
            out.push_str(&format_compact_hcl(other)?);
            Ok(())
        }
    }
}

fn format_compact_hcl<T: Format>(value: &T) -> Result<String, hcl::Error> {
    let mut buf = Vec::new();
    let mut fmt = Formatter::builder()
        .dense(true)
        .compact(true)
        .indent(b" ")
        .prefer_ident_keys(true)
        .build(&mut buf);
    value.format(&mut fmt)?;
    Ok(String::from_utf8(buf).expect("hcl formatter emits valid UTF-8"))
}

fn write_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_and_strips_comments_and_blank_lines() {
        let input = r#"
# top comment
/* block comment */
resource "azurerm_container_app" "api" {
  // padded attributes
  name                = "app"
  resource_group_name = azurerm_resource_group.main.name

  location            = var.location
  environment_id      = local.env_id
}
"#;
        let out = process_hcl(input).expect("process hcl");
        assert!(!out.contains('#'));
        assert!(!out.contains("//"));
        assert!(!out.contains("/*"));
        assert!(out.contains("name=\"app\""));
        assert!(out.contains("resource_group_name=azurerm_resource_group.main.name"));
        assert!(out.contains("location=var.location"));
        assert!(out.contains("environment_id=local.env_id"));
        assert!(!out.contains("\n\n"));

        // Must re-parse cleanly
        let reparsed: Body = hcl::from_str(&out).expect("re-parse compact hcl");
        assert_eq!(reparsed.blocks().count(), 1);
    }

    #[test]
    fn preserves_interpolations_and_masks_secret_blocks_and_sensitive_vars() {
        let input = r#"
variable "api_key" {
  type      = string
  sensitive = true
  default   = "super-secret-default"
}

resource "azurerm_container_app" "web" {
  name = "${var.env}-app"
  secret {
    name  = "db-password"
    value = "x"
  }
  template {
    container {
      env {
        name  = "CONN_STR"
        value = "https://acct.blob.core.windows.net/c?sv=2023&sig=abc"
      }
      env {
        name  = "API_HOST"
        value = "https://api.example.com/${var.env}"
      }
      env {
        name  = "APP_REF"
        value = azurerm_container_app.other.latest_revision_fqdn
      }
    }
  }
}
"#;
        let out = process_hcl(input).expect("process hcl");
        assert!(out.contains("default=\"<REDACTED>\""));
        assert!(out.contains("name=\"${var.env}-app\""));
        assert!(out.contains("name=\"db-password\""));
        assert!(out.contains("value=\"<REDACTED>\""));
        assert!(out.contains("value=\"<URL:"));
        assert!(out.contains("value=\"https://api.example.com/${var.env}\""));
        assert!(out.contains("value=azurerm_container_app.other.latest_revision_fqdn"));

        let _: Body = hcl::from_str(&out).expect("re-parse compact hcl");
    }

    #[test]
    fn preserves_complex_expressions_and_masks_resource_ids() {
        let input = r#"
locals {
  sub_id = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-app"
  items  = [for s in var.services : upper(s)]
  env    = var.is_prod ? "prod" : "dev"
}
"#;
        let out = process_hcl(input).expect("process hcl");
        assert!(out.contains("/subscriptions/<GUID:"));
        assert!(out.contains("[for s in var.services : upper(s)]"));
        assert!(out.contains("var.is_prod ? \"prod\" : \"dev\""));
        let _: Body = hcl::from_str(&out).expect("re-parse compact hcl");
    }
}
