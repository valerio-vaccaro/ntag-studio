fn main() {
    if let Err(e) = pkg_config::Config::new()
        .atleast_version("1.7.1")
        .probe("libnfc")
    {
        panic!("libnfc not found (Debian/Ubuntu: `sudo apt install libnfc-dev`): {e}");
    }
}
