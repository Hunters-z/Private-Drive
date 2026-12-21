package id.privdrive.app

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.media.MediaMetadataRetriever
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import android.net.Uri
import android.provider.OpenableColumns
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.io.FileOutputStream

@InvokeArg
class CopyToCacheArgs {
  lateinit var uri: String
}

@InvokeArg
class MakeThumbnailArgs {
  lateinit var path: String
}

@InvokeArg
class CopyToContentArgs {
  lateinit var uri: String
  lateinit var path: String
}

/**
 * Dialog pilih berkas Android mengembalikan URI `content://`, bukan path
 * berkas yang bisa dibuka Rust. Plugin ini menyalin isinya lewat
 * ContentResolver ke cache aplikasi (nama asli dari DISPLAY_NAME) lalu
 * mengembalikan path salinannya; Rust mengenkripsi + mengunggah dari sana
 * dan menghapus salinan cache sesudahnya.
 */
@TauriPlugin
class ContentCopyPlugin(private val activity: Activity) : Plugin(activity) {
  @Command
  fun copyToCache(invoke: Invoke) {
    val args = invoke.parseArgs(CopyToCacheArgs::class.java)
    try {
      val uri = Uri.parse(args.uri)
      val resolver = activity.contentResolver
      var displayName: String? = null
      resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
          val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
          if (idx >= 0) displayName = cursor.getString(idx)
        }
      }
      val safeName = sanitizeFileName(displayName)
        ?: sanitizeFileName(uri.lastPathSegment)
        ?: "berkas"
      val dir = File(activity.cacheDir, "uploads/${System.nanoTime()}")
      dir.mkdirs()
      val dest = File(dir, safeName)
      val input = resolver.openInputStream(uri)
        ?: throw IllegalStateException("berkas tidak bisa dibuka")
      input.use { stream ->
        FileOutputStream(dest).use { out ->
          val buffer = ByteArray(64 * 1024)
          while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            out.write(buffer, 0, read)
          }
        }
      }
      val res = JSObject()
      res.put("path", dest.absolutePath)
      res.put("name", safeName)
      res.put("size", dest.length())
      invoke.resolve(res)
    } catch (e: Exception) {
      invoke.reject("berkas pilihan tidak bisa dibaca dari penyimpanan HP")
    }
  }

  /**
   * Kebalikan copyToCache: dialog simpan Android (ACTION_CREATE_DOCUMENT)
   * mengembalikan URI `content://` tujuan, bukan path yang bisa ditulis
   * Rust (menulisnya sebagai path gagal "Read-only file system"). Rust
   * mendekripsi dulu ke berkas sementara di cache aplikasi, plugin ini
   * menyalin isinya lewat ContentResolver ke URI tujuan pilihan pengguna
   * (mode "wt" memotong isi lama bila berkas tujuan sudah ada), lalu Rust
   * menghapus berkas sementaranya. Mengembalikan nama tampilan tujuan.
   */
  @Command
  fun copyToContent(invoke: Invoke) {
    val args = invoke.parseArgs(CopyToContentArgs::class.java)
    try {
      val uri = Uri.parse(args.uri)
      val source = File(args.path)
      if (!source.isFile) throw IllegalStateException("berkas sementara tidak ada")
      val resolver = activity.contentResolver
      val output = try {
        resolver.openOutputStream(uri, "wt")
      } catch (_: Exception) {
        resolver.openOutputStream(uri)
      } ?: throw IllegalStateException("tujuan simpan tidak bisa dibuka")
      source.inputStream().use { stream ->
        output.use { out ->
          val buffer = ByteArray(64 * 1024)
          while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            out.write(buffer, 0, read)
          }
          out.flush()
        }
      }
      var displayName: String? = null
      resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
          val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
          if (idx >= 0) displayName = cursor.getString(idx)
        }
      }
      val res = JSObject()
      res.put("path", args.uri)
      res.put("name", sanitizeFileName(displayName) ?: source.name)
      res.put("size", source.length())
      invoke.resolve(res)
    } catch (_: Exception) {
      invoke.reject("berkas tidak bisa disimpan ke tujuan pilihan di penyimpanan HP")
    }
  }

  /**
   * Buat thumbnail JPEG kecil (sisi terpanjang maks 320px) dari berkas
   * lokal saat unggah: gambar (BitmapFactory), video (frame
   * MediaMetadataRetriever), audio (sampul tertanam bila ada), PDF
   * (halaman pertama PdfRenderer). Thumbnail ini yang dienkripsi +
   * diunggah ke channel, jadi daftar berkas memuatnya cepat tanpa
   * mengunduh berkas asli. Gagal membuat thumbnail bukan kegagalan
   * unggah: pemanggil melanjutkan tanpa thumbnail (ikon format).
   */
  @Command
  fun makeThumbnail(invoke: Invoke) {
    val args = invoke.parseArgs(MakeThumbnailArgs::class.java)
    try {
      val source = File(args.path)
      var bitmap: Bitmap? = null
      val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
      BitmapFactory.decodeFile(source.absolutePath, bounds)
      if (bounds.outWidth > 0 && bounds.outHeight > 0) {
        var sample = 1
        while (bounds.outWidth / (sample * 2) >= 320 && bounds.outHeight / (sample * 2) >= 320) {
          sample *= 2
        }
        val options = BitmapFactory.Options().apply { inSampleSize = sample }
        bitmap = BitmapFactory.decodeFile(source.absolutePath, options)
      }
      if (bitmap == null) bitmap = mediaThumbnail(source)
      if (bitmap == null) bitmap = pdfThumbnail(source)
      var bmp = bitmap ?: throw IllegalStateException("thumbnail tidak bisa dibuat")
      // Luruskan orientasi EXIF foto kamera agar thumbnail tidak miring.
      try {
        val exif = ExifInterface(source.absolutePath)
        val orientation = exif.getAttributeInt(
          ExifInterface.TAG_ORIENTATION,
          ExifInterface.ORIENTATION_NORMAL
        )
        val degrees = when (orientation) {
          ExifInterface.ORIENTATION_ROTATE_90 -> 90f
          ExifInterface.ORIENTATION_ROTATE_180 -> 180f
          ExifInterface.ORIENTATION_ROTATE_270 -> 270f
          else -> 0f
        }
        if (degrees != 0f) {
          val matrix = Matrix().apply { postRotate(degrees) }
          val rotated = Bitmap.createBitmap(bmp, 0, 0, bmp.width, bmp.height, matrix, true)
          if (rotated !== bmp) bmp.recycle()
          bmp = rotated
        }
      } catch (_: Exception) {
        // Tanpa EXIF pun thumbnail tetap dipakai apa adanya.
      }
      val longest = maxOf(bmp.width, bmp.height)
      if (longest > 320) {
        val scale = 320f / longest
        val scaled = Bitmap.createScaledBitmap(
          bmp,
          maxOf(1, (bmp.width * scale).toInt()),
          maxOf(1, (bmp.height * scale).toInt()),
          true
        )
        if (scaled !== bmp) bmp.recycle()
        bmp = scaled
      }
      val dir = File(activity.cacheDir, "thumbs/${System.nanoTime()}")
      dir.mkdirs()
      val dest = File(dir, "thumbnail.jpg")
      FileOutputStream(dest).use { out ->
        bmp.compress(Bitmap.CompressFormat.JPEG, 70, out)
      }
      bmp.recycle()
      val res = JSObject()
      res.put("path", dest.absolutePath)
      res.put("size", dest.length())
      invoke.resolve(res)
    } catch (_: Exception) {
      invoke.reject("thumbnail tidak bisa dibuat")
    }
  }

  /** Frame video / sampul audio tertanam lewat MediaMetadataRetriever. */
  private fun mediaThumbnail(source: File): Bitmap? {
    val retriever = MediaMetadataRetriever()
    return try {
      retriever.setDataSource(source.absolutePath)
      // Video: frame sekitar 1 detik (atau tengah bila lebih pendek).
      val durationMs = retriever
        .extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
        ?.toLongOrNull() ?: 0L
      val atUs = when {
        durationMs > 2000 -> 1_000_000L
        durationMs > 0 -> durationMs * 500L
        else -> 0L
      }
      retriever.getFrameAtTime(atUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
        ?: retriever.embeddedPicture?.let { bytes ->
          BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        }
    } catch (_: Exception) {
      null
    } finally {
      try { retriever.release() } catch (_: Exception) {}
    }
  }

  /** Halaman pertama PDF sebagai thumbnail. */
  private fun pdfThumbnail(source: File): Bitmap? {
    if (!source.name.lowercase().endsWith(".pdf")) return null
    var fd: ParcelFileDescriptor? = null
    var renderer: PdfRenderer? = null
    return try {
      fd = ParcelFileDescriptor.open(source, ParcelFileDescriptor.MODE_READ_ONLY)
      renderer = PdfRenderer(fd)
      if (renderer.pageCount < 1) return null
      val page = renderer.openPage(0)
      val scale = 320f / maxOf(page.width, page.height).coerceAtLeast(1)
      val bmp = Bitmap.createBitmap(
        maxOf(1, (page.width * scale).toInt()),
        maxOf(1, (page.height * scale).toInt()),
        Bitmap.Config.ARGB_8888
      )
      bmp.eraseColor(android.graphics.Color.WHITE)
      page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
      page.close()
      bmp
    } catch (_: Exception) {
      null
    } finally {
      try { renderer?.close() } catch (_: Exception) {}
      try { fd?.close() } catch (_: Exception) {}
    }
  }

  private fun sanitizeFileName(raw: String?): String? {
    if (raw.isNullOrBlank()) return null
    // Nama tampilan tidak boleh mengandung pemisah path / karakter kontrol.
    val cleaned = raw.substringAfterLast('/').substringAfterLast('\\')
      .filter { it.code >= 32 }
      .trim()
    return cleaned.takeIf { it.isNotEmpty() && it != "." && it != ".." }
  }
}
