fn main() -> std::io::Result<()> {
    arca_import_plugins::serve::<arca_import_plugins::Ssh>("arca-import-ssh-linux")
}
