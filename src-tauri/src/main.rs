// Jendela konsol tambahan di Windows pada build release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    private_lib::run()
}
