fn main() -> std::io::Result<()> {
    arca_import_plugins::serve::<arca_import_plugins::Block>("arca-import-kvm-block")
}
