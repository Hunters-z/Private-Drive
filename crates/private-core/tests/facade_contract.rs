//! Bukti compile-time bahwa facade cocok dengan kontrak yang diasumsikan
//! shell Tauri (`src-tauri/src/lib.rs`): nama method, tipe argumen, tipe
//! hasil, dan `Serialize` untuk tipe yang dikirim ke frontend.
//! Fungsi ini tidak pernah dijalankan (tidak menyentuh jaringan/akun).

use private_core::{AccountsState, AppStatus, FileEntry, LoginStep, PrivateCore, UserProfile};
use std::path::PathBuf;

fn assert_serialize<T: serde::Serialize>() {}

#[allow(dead_code)]
async fn shell_contract(core: &mut PrivateCore) {
    assert_serialize::<AppStatus>();
    assert_serialize::<FileEntry>();
    assert_serialize::<LoginStep>();
    assert_serialize::<AccountsState>();
    assert_serialize::<UserProfile>();

    let _: PrivateCore = PrivateCore::new(PathBuf::from("/tmp")).unwrap();
    let _: AppStatus = core.app_status().await.unwrap();
    let _: () = core
        .setup_credentials(12345678_i64, "hash".to_string())
        .await
        .unwrap();
    let _: LoginStep = core
        .login_start("+6281234567890".to_string())
        .await
        .unwrap();
    let _: LoginStep = core.login_code("12345".to_string()).await.unwrap();
    let _: LoginStep = core.login_2fa("password".to_string()).await.unwrap();
    let _: Vec<FileEntry> = core.list_files(None).await.unwrap();
    let _: Vec<FileEntry> = core.list_files(Some("folder".to_string())).await.unwrap();
    let _: FileEntry = core
        .create_folder("Dokumen".to_string(), None)
        .await
        .unwrap();
    let _: FileEntry = core
        .upload_file("/tmp/file.txt".to_string(), Some("folder".to_string()))
        .await
        .unwrap();
    let _: String = core
        .download_file("file-id".to_string(), "/tmp/file.txt".to_string())
        .await
        .unwrap();
    let _: () = core.delete_file("file-id".to_string()).await.unwrap();
    let _: () = core
        .set_passphrase("frasa panjang".to_string())
        .await
        .unwrap();
    let _: () = core.lock_vault().await.unwrap();
    let _: UserProfile = core.get_profile().await.unwrap();
    let _: UserProfile = core
        .update_profile("Jhon".to_string(), "".to_string(), "bio".to_string())
        .await
        .unwrap();
    let _: () = core
        .set_profile_photo("/tmp/foto.jpg".to_string())
        .await
        .unwrap();
    let _: AccountsState = core
        .rename_account("akun-1".to_string(), "Utama".to_string())
        .await
        .unwrap();
}
