//! Regenerate the checked-in contracts from the executable Rust definitions.
use std::{fs, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::create_dir_all(root.join("ontology"))?;
    fs::create_dir_all(root.join("schemas"))?;
    fs::write(
        root.join("schemas/mcp-tools.json"),
        // The complete catalog: every tool a host can expose with --allow.
        ipg_json::to_vec_pretty(&iron_privacy_guard::mcp::tool_catalog(
            &iron_privacy_guard::mcp::Config {
                allowed: iron_privacy_guard::mcp::Exposure::All,
                ..Default::default()
            },
        ))?,
    )?;
    fs::write(
        root.join("ontology/knowledge.jsonld"),
        ipg_json::to_vec_pretty(&iron_privacy_guard::knowledge::export())?,
    )?;
    fs::write(
        root.join("ontology/ipg.jsonld"),
        ipg_json::to_vec_pretty(&iron_privacy_guard::ontology::export())?,
    )?;
    for (name, schema) in iron_privacy_guard::schemas()
        .as_object()
        .expect("schema map")
    {
        fs::write(
            root.join(format!("schemas/{name}.json")),
            ipg_json::to_vec_pretty(schema)?,
        )?;
    }
    Ok(())
}
