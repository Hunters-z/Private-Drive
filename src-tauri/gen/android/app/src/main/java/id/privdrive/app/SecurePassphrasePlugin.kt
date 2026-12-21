package id.privdrive.app

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class PassphraseAccountArgs {
  lateinit var accountId: String
}

@InvokeArg
class StorePassphraseArgs {
  lateinit var accountId: String
  lateinit var passphrase: String
}

/**
 * Opsi "ingat passphrase di HP ini": passphrase dienkripsi AES-256-GCM
 * dengan kunci di Android Keystore yang wajib autentikasi pengguna
 * (sidik jari kuat atau PIN/pola/kata sandi layar) setiap kali dipakai.
 * Yang disimpan di SharedPreferences hanya IV + ciphertext; passphrase
 * asli tidak pernah ditulis apa adanya. Kunci batal otomatis bila
 * sidik jari baru didaftarkan di HP. Bisa dimatikan kapan pun dari
 * Pengaturan (kunci + ciphertext dihapus).
 *
 * Butuh Android 9 (API 28)+ untuk BiometricPrompt framework; di bawah
 * itu fitur dilaporkan tidak tersedia dan passphrase diketik seperti
 * biasa.
 */
@TauriPlugin
class SecurePassphrasePlugin(private val activity: Activity) : Plugin(activity) {
  private val prefs
    get() = activity.getSharedPreferences("private-secure-passphrase", Context.MODE_PRIVATE)

  private fun alias(accountId: String) = "private_passphrase_$accountId"
  private fun ivKey(accountId: String) = "iv_$accountId"
  private fun cipherKey(accountId: String) = "cipher_$accountId"

  private fun stored(accountId: String): Boolean =
    prefs.contains(ivKey(accountId)) && prefs.contains(cipherKey(accountId))

  private fun available(): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
    val keyguard = activity.getSystemService(KeyguardManager::class.java)
    if (keyguard == null || !keyguard.isDeviceSecure) return false
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val manager = activity.getSystemService(BiometricManager::class.java)
      val result = manager?.canAuthenticate(
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
          BiometricManager.Authenticators.DEVICE_CREDENTIAL
      )
      return result == BiometricManager.BIOMETRIC_SUCCESS
    }
    return true
  }

  @Command
  fun passphraseStatus(invoke: Invoke) {
    val args = invoke.parseArgs(PassphraseAccountArgs::class.java)
    val res = JSObject()
    res.put("available", available())
    res.put("stored", stored(args.accountId))
    invoke.resolve(res)
  }

  @Command
  fun clearPassphrase(invoke: Invoke) {
    val args = invoke.parseArgs(PassphraseAccountArgs::class.java)
    clearStored(args.accountId)
    invoke.resolve()
  }

  private fun clearStored(accountId: String) {
    prefs.edit().remove(ivKey(accountId)).remove(cipherKey(accountId)).apply()
    try {
      val keyStore = KeyStore.getInstance("AndroidKeyStore")
      keyStore.load(null)
      if (keyStore.containsAlias(alias(accountId))) {
        keyStore.deleteEntry(alias(accountId))
      }
    } catch (_: Exception) {
      // Kunci sudah tidak ada; ciphertext sudah dibuang di atas.
    }
  }

  private fun getOrCreateKey(accountId: String): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore")
    keyStore.load(null)
    (keyStore.getEntry(alias(accountId), null) as? KeyStore.SecretKeyEntry)?.let {
      return it.secretKey
    }
    val builder = KeyGenParameterSpec.Builder(
      alias(accountId),
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(
        0,
        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
      )
    } else {
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    generator.init(builder.build())
    return generator.generateKey()
  }

  private fun authenticate(
    title: String,
    subtitle: String,
    cipher: Cipher,
    onSuccess: (Cipher) -> Unit,
    onError: (String) -> Unit
  ) {
    activity.runOnUiThread {
      try {
        val promptBuilder = BiometricPrompt.Builder(activity)
          .setTitle(title)
          .setSubtitle(subtitle)
        // Sidik jari terbaca langsung berhasil, tanpa ketukan
        // konfirmasi tambahan yang terasa seperti bacaan lambat.
        // Autentikasi CryptoObject tetap wajib sidik jari/PIN.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
          promptBuilder.setConfirmationRequired(false)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          promptBuilder.setAllowedAuthenticators(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
              BiometricManager.Authenticators.DEVICE_CREDENTIAL
          )
        } else {
          @Suppress("DEPRECATION")
          promptBuilder.setDeviceCredentialAllowed(true)
        }
        val prompt = promptBuilder.build()
        prompt.authenticate(
          BiometricPrompt.CryptoObject(cipher),
          CancellationSignal(),
          activity.mainExecutor,
          object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
              val authedCipher = result.cryptoObject?.cipher
              if (authedCipher == null) {
                onError("Autentikasi gagal. Ketik passphrase seperti biasa.")
              } else {
                onSuccess(authedCipher)
              }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
              onError(
                when (errorCode) {
                  BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
                  BiometricPrompt.BIOMETRIC_ERROR_CANCELED ->
                    "Dibatalkan. Ketik passphrase seperti biasa."
                  else -> "Autentikasi gagal. Ketik passphrase seperti biasa."
                }
              )
            }
          }
        )
      } catch (_: Exception) {
        onError("Sidik jari/PIN tidak bisa dipakai di HP ini. Ketik passphrase seperti biasa.")
      }
    }
  }

  @Command
  fun storePassphrase(invoke: Invoke) {
    val args = invoke.parseArgs(StorePassphraseArgs::class.java)
    if (!available()) {
      invoke.reject("Ingat passphrase butuh kunci layar (sidik jari/PIN) dan Android 9+.")
      return
    }
    try {
      // Kunci lama dibuang dulu agar passphrase tersimpan selalu
      // memakai kunci + IV baru.
      clearStored(args.accountId)
      val key = getOrCreateKey(args.accountId)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key)
      authenticate(
        "Simpan passphrase di HP ini",
        "Konfirmasi dengan sidik jari atau PIN layar",
        cipher,
        onSuccess = { authed ->
          try {
            val encrypted = authed.doFinal(args.passphrase.toByteArray(Charsets.UTF_8))
            prefs.edit()
              .putString(ivKey(args.accountId), Base64.encodeToString(authed.iv, Base64.NO_WRAP))
              .putString(cipherKey(args.accountId), Base64.encodeToString(encrypted, Base64.NO_WRAP))
              .apply()
            invoke.resolve()
          } catch (_: Exception) {
            clearStored(args.accountId)
            invoke.reject("Passphrase gagal disimpan terenkripsi di HP ini.")
          }
        },
        onError = { message -> invoke.reject(message) }
      )
    } catch (_: Exception) {
      invoke.reject("Passphrase gagal disimpan terenkripsi di HP ini.")
    }
  }

  @Command
  fun unlockPassphrase(invoke: Invoke) {
    val args = invoke.parseArgs(PassphraseAccountArgs::class.java)
    if (!stored(args.accountId)) {
      invoke.reject("Passphrase belum disimpan di HP ini.")
      return
    }
    try {
      val keyStore = KeyStore.getInstance("AndroidKeyStore")
      keyStore.load(null)
      val entry = keyStore.getEntry(alias(args.accountId), null) as? KeyStore.SecretKeyEntry
        ?: throw IllegalStateException("kunci tidak ada")
      val iv = Base64.decode(prefs.getString(ivKey(args.accountId), null), Base64.NO_WRAP)
      val encrypted = Base64.decode(prefs.getString(cipherKey(args.accountId), null), Base64.NO_WRAP)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, entry.secretKey, GCMParameterSpec(128, iv))
      authenticate(
        "Buka brankas Private",
        "Konfirmasi dengan sidik jari atau PIN layar",
        cipher,
        onSuccess = { authed ->
          try {
            val plain = authed.doFinal(encrypted)
            val res = JSObject()
            res.put("passphrase", String(plain, Charsets.UTF_8))
            invoke.resolve(res)
          } catch (_: Exception) {
            invoke.reject("Passphrase tersimpan tidak bisa dibuka. Ketik seperti biasa.")
          }
        },
        onError = { message -> invoke.reject(message) }
      )
    } catch (_: KeyPermanentlyInvalidatedException) {
      // Sidik jari baru didaftarkan: kunci lama batal demi keamanan.
      clearStored(args.accountId)
      invoke.reject("Sidik jari HP berubah, passphrase tersimpan dihapus. Ketik seperti biasa lalu aktifkan lagi bila mau.")
    } catch (_: Exception) {
      invoke.reject("Passphrase tersimpan tidak bisa dibuka. Ketik seperti biasa.")
    }
  }
}
