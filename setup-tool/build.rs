fn main() {
    #[cfg(feature = "gui")]
    {
        slint_build::compile("ui/app.slint").expect("Slint UI");
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("schranka.rs");
        slint_build::compile_with_output_path("ui/schranka.slint", out, slint_build::CompilerConfiguration::new())
            .expect("Slint UI isds-schranka");
    }
}
