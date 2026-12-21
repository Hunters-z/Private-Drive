package id.privdrive.app

import android.os.Bundle
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  private var webView: WebView? = null

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    this.webView = webView
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)

    // TauriActivity mematikan penanganan back bawaan Wry
    // (handleBackNavigation = false), jadi tanpa callback ini
    // tombol/gestur kembali Android langsung menutup aplikasi
    // dari layar mana pun. Di sini back diteruskan ke frontend
    // lewat window.__privateHandleBack(): true berarti frontend
    // sudah mundur selangkah (tutup preview/modal, keluar folder,
    // kembali ke tab Berkas). false berarti memang sudah di
    // beranda, jadi back bawaan (keluar) diteruskan.
    val callback = object : OnBackPressedCallback(true) {
      override fun handleOnBackPressed() {
        val view = webView
        if (view == null) {
          exitWithDefaultBack()
          return
        }
        view.evaluateJavascript(
          "window.__privateHandleBack ? window.__privateHandleBack() : false"
        ) { result ->
          if (result != "true") {
            exitWithDefaultBack()
          }
        }
      }

      private fun exitWithDefaultBack() {
        isEnabled = false
        onBackPressedDispatcher.onBackPressed()
        isEnabled = true
      }
    }
    onBackPressedDispatcher.addCallback(this, callback)
  }
}
