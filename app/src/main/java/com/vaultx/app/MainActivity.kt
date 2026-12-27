
package com.vaultx.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

private val Background = Color(0xFF101827)
private val SurfaceDark = Color(0xFF1B2638)
private val Mint = Color(0xFF67E8C1)
private val Muted = Color(0xFF9AA8BA)

data class VaultEntry(
    val id: Long,
    val title: String,
    val username: String,
    val password: String,
    val website: String
)

class SecureVault(context: Context) {

    private val prefs = context.getSharedPreferences(
        "vaultx_secure_store", Context.MODE_PRIVATE
    )

    private fun encode(data: ByteArray) =
        Base64.encodeToString(data, Base64.NO_WRAP)

    private fun decode(data: String) =
        Base64.decode(data, Base64.NO_WRAP)

    fun exists() =
        prefs.contains("salt") && prefs.contains("data")

    fun hasRecoveryCode() =
        prefs.contains("recovery_salt") && prefs.contains("recovery_data")

    private fun deriveKey(password: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password, salt, 310000, 256)

        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun deriveRecoveryKey(code: String, salt: ByteArray): ByteArray {
        // Recovery codes are generated randomly and have high entropy.
        // A separate KDF iteration count keeps first-time setup responsive.
        val spec = PBEKeySpec(code.toCharArray(), salt, 120000, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun createRecoveryCode(masterPassword: String): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val random = SecureRandom()
        val rawCode = buildString {
            repeat(16) { append(alphabet[random.nextInt(alphabet.length)]) }
        }
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(deriveRecoveryKey(rawCode, salt), "AES"),
            GCMParameterSpec(128, nonce)
        )
        val encryptedPassword = cipher.doFinal(masterPassword.toByteArray(Charsets.UTF_8))
        check(
            prefs.edit()
                .putString("recovery_salt", encode(salt))
                .putString("recovery_data", encode(nonce + encryptedPassword))
                .commit()
        ) { "ذخیره کد بازیابی انجام نشد." }
        return rawCode.chunked(4).joinToString("-")
    }

    fun recoverMasterPassword(recoveryCode: String): String {
        val saltText = prefs.getString("recovery_salt", null)
            ?: throw IllegalStateException("کد بازیابی برای این گاوصندوق ثبت نشده است.")
        val dataText = prefs.getString("recovery_data", null)
            ?: throw IllegalStateException("کد بازیابی برای این گاوصندوق ثبت نشده است.")
        val normalized = recoveryCode.uppercase().filter { it.isLetterOrDigit() }
        require(normalized.length == 16) { "کد بازیابی معتبر نیست." }
        val salt = decode(saltText)
        val blob = decode(dataText)
        require(blob.size > 28) { "کد بازیابی معتبر نیست." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(deriveRecoveryKey(normalized, salt), "AES"),
            GCMParameterSpec(128, blob.copyOfRange(0, 12))
        )
        return cipher.doFinal(blob.copyOfRange(12, blob.size))
            .toString(Charsets.UTF_8)
    }

    fun save(password: CharArray, entries: List<VaultEntry>) {
        val salt = if (exists()) {
            decode(prefs.getString("salt", "")!!)
        } else {
            ByteArray(16).also { SecureRandom().nextBytes(it) }
        }

        val nonce = ByteArray(12)
        SecureRandom().nextBytes(nonce)

        val json = JSONArray()

        entries.forEach {
            json.put(
                JSONObject()
                    .put("id", it.id)
                    .put("title", it.title)
                    .put("username", it.username)
                    .put("password", it.password)
                    .put("website", it.website)
            )
        }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")

        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(deriveKey(password, salt), "AES"),
            GCMParameterSpec(128, nonce)
        )

        val encrypted = cipher.doFinal(
            json.toString().toByteArray(Charsets.UTF_8)
        )

        prefs.edit()
            .putString("salt", encode(salt))
            .putString("data", encode(nonce + encrypted))
            .commit()
    }

    fun load(password: CharArray): List<VaultEntry> {
        val salt = decode(prefs.getString("salt", "")!!)
        val blob = decode(prefs.getString("data", "")!!)

        require(blob.size > 28)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")

        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(deriveKey(password, salt), "AES"),
            GCMParameterSpec(128, blob.copyOfRange(0, 12))
        )

        val decrypted = cipher.doFinal(blob.copyOfRange(12, blob.size))
            .toString(Charsets.UTF_8)

        val json = JSONArray(decrypted)

        return (0 until json.length()).map {
            val item = json.getJSONObject(it)

            VaultEntry(
                item.getLong("id"),
                item.getString("title"),
                item.getString("username"),
                item.getString("password"),
                item.getString("website")
            )
        }
    }
}

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                VaultXApp()
            }
        }
    }
}

@Composable
fun VaultXApp() {

    val context = LocalContext.current
    val vault = remember { SecureVault(context) }

    var unlocked by remember { mutableStateOf(false) }
    var masterPassword by remember { mutableStateOf("") }
    var entries by remember { mutableStateOf(emptyList<VaultEntry>()) }
    var error by remember { mutableStateOf("") }

    var search by remember { mutableStateOf("") }
    var showEditor by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<VaultEntry?>(null) }
    var visiblePasswords by remember { mutableStateOf(setOf<Long>()) }
    var recoveryCodeForExisting by remember { mutableStateOf("") }
    var recoveryBusy by remember { mutableStateOf(false) }
    val screenScope = rememberCoroutineScope()

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Mint,
            background = Background,
            surface = SurfaceDark,
            onSurface = Color.White
        )
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Background
        ) {

            if (!unlocked) {

                LockScreen(
                    exists = vault.exists(),
                    error = error,
                    onUnlock = { password ->
                        try {
                            val loaded = vault.load(password.toCharArray())
                            masterPassword = password
                            entries = loaded
                            unlocked = true
                            error = ""
                        } catch (e: Exception) {
                            error = "رمز اصلی اشتباه است."
                        }
                    },
                    onCreateVault = { password ->
                        vault.save(password.toCharArray(), emptyList())
                        vault.createRecoveryCode(password)
                    },
                    onCreated = { password ->
                        masterPassword = password
                        entries = emptyList()
                        unlocked = true
                        error = ""
                    },
                    onRecover = { code -> vault.recoverMasterPassword(code) }
                )

            } else {

                Column(
                    Modifier
                        .fillMaxSize()
                        .padding(20.dp)
                ) {

                    Row(verticalAlignment = Alignment.CenterVertically) {

                        Column(Modifier.weight(1f)) {
                            Text(
                                "VaultX",
                                fontSize = 30.sp,
                                fontWeight = FontWeight.ExtraBold,
                                color = Color.White
                            )

                            Text(
                                "گاوصندوق دیجیتال شما",
                                color = Muted,
                                fontSize = 12.sp
                            )
                        }

                        IconButton(
                            enabled = !recoveryBusy,
                            onClick = {
                                recoveryBusy = true
                                screenScope.launch {
                                    try {
                                        recoveryCodeForExisting = withContext(Dispatchers.IO) {
                                            vault.createRecoveryCode(masterPassword)
                                        }
                                    } finally {
                                        recoveryBusy = false
                                    }
                                }
                            }
                        ) {
                            Icon(Icons.Default.Key, "ساخت یا بازنشانی کد بازیابی", tint = Mint)
                        }

                        IconButton(onClick = {
                            masterPassword = ""
                            entries = emptyList()
                            recoveryCodeForExisting = ""
                            unlocked = false
                        }) {
                            Icon(Icons.Default.Lock, null, tint = Mint)
                        }
                    }

                    if (recoveryCodeForExisting.isNotBlank()) {
                        Spacer(Modifier.height(12.dp))
                        Column(
                            Modifier.fillMaxWidth()
                                .background(SurfaceDark, RoundedCornerShape(18.dp))
                                .padding(14.dp)
                        ) {
                            Text("کد بازیابی جدید", color = Mint, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = recoveryCodeForExisting,
                                onValueChange = {},
                                readOnly = true,
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                trailingIcon = {
                                    IconButton(onClick = {
                                        copyToClipboard(context, recoveryCodeForExisting)
                                    }) {
                                        Icon(Icons.Default.ContentCopy, "کپی کد بازیابی", tint = Mint)
                                    }
                                }
                            )
                            Text(
                                "کد را در جای امن ذخیره کن. با ساخت کد جدید، کد قبلی دیگر معتبر نیست.",
                                color = Color(0xFFFFC66D),
                                fontSize = 12.sp
                            )
                        }
                    }

                    Spacer(Modifier.height(22.dp))

                    Row(
                        Modifier
                            .fillMaxWidth()
                            .background(
                                SurfaceDark,
                                RoundedCornerShape(18.dp)
                            )
                            .padding(18.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {

                        Column(Modifier.weight(1f)) {
                            Text("تعداد حساب‌ها", color = Muted)
                            Text(
                                "${entries.size}",
                                fontSize = 30.sp,
                                color = Color.White,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Icon(
                            Icons.Default.Shield,
                            null,
                            tint = Mint,
                            modifier = Modifier.size(42.dp)
                        )
                    }

                    Spacer(Modifier.height(18.dp))

                    OutlinedTextField(
                        value = search,
                        onValueChange = { search = it },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("جست‌وجوی رمزها...") },
                        leadingIcon = {
                            Icon(Icons.Default.Search, null)
                        },
                        singleLine = true,
                        shape = RoundedCornerShape(15.dp)
                    )

                    Spacer(Modifier.height(15.dp))

                    Row(verticalAlignment = Alignment.CenterVertically) {

                        Text(
                            "حساب‌های من",
                            color = Color.White,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )

                        Button(onClick = {
                            editing = null
                            showEditor = true
                        }) {
                            Icon(Icons.Default.Add, null)
                            Text(" افزودن")
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    val filtered = entries.filter {
                        it.title.contains(search, true) ||
                        it.username.contains(search, true) ||
                        it.website.contains(search, true)
                    }

                    if (filtered.isEmpty()) {

                        Box(
                            Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(
                                    Icons.Default.Key,
                                    null,
                                    tint = Muted,
                                    modifier = Modifier.size(50.dp)
                                )

                                Spacer(Modifier.height(12.dp))

                                Text(
                                    "هنوز حسابی ذخیره نکرده‌ای",
                                    color = Muted
                                )
                            }
                        }

                    } else {

                        LazyColumn(
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                            contentPadding = PaddingValues(bottom = 25.dp)
                        ) {

                            items(filtered, key = { it.id }) { entry ->

                                EntryCard(
                                    entry = entry,
                                    revealed = entry.id in visiblePasswords,
                                    onReveal = {
                                        visiblePasswords =
                                            if (entry.id in visiblePasswords)
                                                visiblePasswords - entry.id
                                            else
                                                visiblePasswords + entry.id
                                    },
                                    onCopy = { copyToClipboard(context, it) },
                                    onEdit = {
                                        editing = entry
                                        showEditor = true
                                    },
                                    onDelete = {
                                        entries = entries.filterNot { it.id == entry.id }
                                        vault.save(masterPassword.toCharArray(), entries)
                                    }
                                )
                            }
                        }
                    }
                }

                if (showEditor) {

                    EntryEditor(
                        existing = editing,
                        onDismiss = { showEditor = false },
                        onSave = { entry ->

                            entries = if (editing == null) {
                                entries + entry
                            } else {
                                entries.map {
                                    if (it.id == entry.id) entry else it
                                }
                            }

                            vault.save(masterPassword.toCharArray(), entries)
                            showEditor = false
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun LockScreen(
    exists: Boolean,
    error: String,
    onUnlock: (String) -> Unit,
    onCreateVault: (String) -> String,
    onCreated: (String) -> Unit,
    onRecover: (String) -> String
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf("") }
    var recoveryCode by remember { mutableStateOf("") }
    var recoveryInput by remember { mutableStateOf("") }
    var showRecoveryInput by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(Icons.Default.Shield, null, tint = Mint, modifier = Modifier.size(85.dp))
        Spacer(Modifier.height(18.dp))
        Text("VaultX", fontSize = 34.sp, fontWeight = FontWeight.ExtraBold, color = Color.White)
        Text(
            if (exists) "رمز اصلی را وارد کن" else "یک رمز اصلی قدرتمند بساز",
            color = Muted
        )
        Spacer(Modifier.height(25.dp))

        OutlinedTextField(
            value = password,
            onValueChange = { password = it; localError = "" },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("رمز اصلی") },
            singleLine = true,
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { visible = !visible }) {
                    Icon(if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                }
            }
        )

        if (!exists) {
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = confirmation,
                onValueChange = { confirmation = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("تکرار رمز اصلی") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation()
            )
        }

        if (recoveryCode.isNotBlank()) {
            Spacer(Modifier.height(16.dp))
            Text("کد بازیابی گاوصندوق", color = Mint, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = recoveryCode,
                onValueChange = {},
                readOnly = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                trailingIcon = {
                    IconButton(onClick = { copyToClipboard(context, recoveryCode) }) {
                        Icon(Icons.Default.ContentCopy, "کپی کد بازیابی", tint = Mint)
                    }
                }
            )
            Text(
                "این کد را در جای امن ذخیره کنید. با این کد می‌توانید در صورت فراموشی رمز اصلی، دوباره به گاوصندوق دسترسی پیدا کنید. کد را در اختیار دیگران نگذارید.",
                color = Color(0xFFFFC66D),
                fontSize = 12.sp
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onCreated(password) },
                modifier = Modifier.fillMaxWidth().height(52.dp),
                enabled = !busy
            ) { Text("کد را ذخیره کردم؛ ورود به VaultX") }
        } else {
            if (error.isNotBlank() || localError.isNotBlank()) {
                Text(error.ifBlank { localError }, color = Color(0xFFFF7777), fontSize = 12.sp)
            }
            Spacer(Modifier.height(20.dp))
            Button(
                onClick = {
                    when {
                        password.length < 10 -> localError = "حداقل ۱۰ کاراکتر وارد کن."
                        !exists && password != confirmation -> localError = "رمزها یکسان نیستند."
                        busy -> Unit
                        exists -> onUnlock(password)
                        else -> {
                            busy = true
                            localError = ""
                            scope.launch {
                                try {
                                    val generated = withContext(Dispatchers.IO) {
                                        onCreateVault(password)
                                    }
                                    recoveryCode = generated
                                } catch (e: Exception) {
                                    localError = e.message ?: "ساخت کد بازیابی ناموفق بود."
                                } finally {
                                    busy = false
                                }
                            }
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth().height(54.dp),
                shape = RoundedCornerShape(15.dp),
                enabled = !busy
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    Text(if (exists) "ورود به VaultX" else "ساخت گاوصندوق")
                }
            }

            if (exists) {
                TextButton(onClick = { showRecoveryInput = !showRecoveryInput }) {
                    Text("رمز اصلی را فراموش کرده‌ای؟ بازیابی با کد")
                }
                if (showRecoveryInput) {
                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = { recoveryInput = it.uppercase(); localError = "" },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("کد بازیابی") },
                        singleLine = true,
                        trailingIcon = {
                            IconButton(onClick = { copyToClipboard(context, recoveryInput) }) {
                                Icon(Icons.Default.ContentCopy, null)
                            }
                        }
                    )
                    Button(
                        onClick = {
                            if (recoveryInput.isBlank() || busy) return@Button
                            busy = true
                            localError = ""
                            scope.launch {
                                try {
                                    val recovered = withContext(Dispatchers.IO) { onRecover(recoveryInput) }
                                    onUnlock(recovered)
                                } catch (e: Exception) {
                                    localError = "کد بازیابی اشتباه است یا برای این گاوصندوق ثبت نشده."
                                } finally {
                                    busy = false
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy
                    ) { Text("بازیابی و ورود") }
                }
            }
        }

        Spacer(Modifier.height(15.dp))
        Text("اطلاعات رمزگذاری‌شده روی دستگاه ذخیره می‌شوند.", color = Muted, fontSize = 11.sp)
    }
}

@Composable
fun EntryCard(
    entry: VaultEntry,
    revealed: Boolean,
    onReveal: () -> Unit,
    onCopy: (String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {

    var menu by remember { mutableStateOf(false) }

    Column(
        Modifier
            .fillMaxWidth()
            .background(SurfaceDark, RoundedCornerShape(18.dp))
            .padding(16.dp)
    ) {

        Row(verticalAlignment = Alignment.CenterVertically) {

            Icon(
                Icons.Default.Language,
                null,
                tint = Mint,
                modifier = Modifier.size(32.dp)
            )

            Spacer(Modifier.width(12.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    entry.title,
                    color = Color.White,
                    fontWeight = FontWeight.Bold
                )
                Text(entry.website, color = Muted, fontSize = 12.sp)
            }

            Box {
                IconButton(onClick = { menu = true }) {
                    Icon(Icons.Default.MoreVert, null, tint = Muted)
                }

                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(
                        text = { Text("ویرایش") },
                        onClick = { menu = false; onEdit() }
                    )
                    DropdownMenuItem(
                        text = { Text("حذف") },
                        onClick = { menu = false; onDelete() }
                    )
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        Text("نام کاربری", color = Muted, fontSize = 11.sp)

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                entry.username,
                color = Color.White,
                modifier = Modifier.weight(1f)
            )

            IconButton(onClick = { onCopy(entry.username) }) {
                Icon(Icons.Default.ContentCopy, null, tint = Muted)
            }
        }

        Text("رمز عبور", color = Muted, fontSize = 11.sp)

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (revealed) entry.password else "••••••••••••",
                color = Color.White,
                modifier = Modifier.weight(1f)
            )

            IconButton(onClick = onReveal) {
                Icon(
                    if (revealed) Icons.Default.VisibilityOff
                    else Icons.Default.Visibility,
                    null,
                    tint = Muted
                )
            }

            IconButton(onClick = { onCopy(entry.password) }) {
                Icon(Icons.Default.ContentCopy, null, tint = Mint)
            }
        }
    }
}

@Composable
fun EntryEditor(
    existing: VaultEntry?,
    onDismiss: () -> Unit,
    onSave: (VaultEntry) -> Unit
) {

    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var website by remember { mutableStateOf(existing?.website ?: "") }
    var visible by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,

        title = {
            Text(if (existing == null) "افزودن حساب" else "ویرایش حساب")
        },

        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {

                OutlinedTextField(
                    title,
                    { title = it },
                    label = { Text("عنوان حساب *") },
                    singleLine = true
                )

                OutlinedTextField(
                    username,
                    { username = it },
                    label = { Text("نام کاربری / ایمیل") },
                    singleLine = true
                )

                OutlinedTextField(
                    password,
                    { password = it },
                    label = { Text("رمز عبور *") },
                    singleLine = true,
                    visualTransformation =
                        if (visible) VisualTransformation.None
                        else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { visible = !visible }) {
                            Icon(Icons.Default.Visibility, null)
                        }
                    }
                )

                TextButton(onClick = {
                    password = generateStrongPassword()
                }) {
                    Icon(Icons.Default.AutoAwesome, null)
                    Text(" تولید رمز قدرتمند")
                }

                OutlinedTextField(
                    website,
                    { website = it },
                    label = { Text("آدرس سایت") },
                    singleLine = true
                )
            }
        },

        confirmButton = {
            TextButton(
                enabled = title.isNotBlank() && password.isNotBlank(),
                onClick = {
                    onSave(
                        VaultEntry(
                            existing?.id ?: System.currentTimeMillis(),
                            title.trim(),
                            username,
                            password,
                            website
                        )
                    )
                }
            ) {
                Text("ذخیره")
            }
        },

        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("انصراف")
            }
        },

        containerColor = SurfaceDark,
        titleContentColor = Color.White,
        textContentColor = Color.White
    )
}

fun generateStrongPassword(): String {

    val chars =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%&*_-+"

    val random = SecureRandom()

    return (1..20).map {
        chars[random.nextInt(chars.length)]
    }.joinToString("")
}

fun copyToClipboard(context: Context, value: String) {

    val clipboard =
        context.getSystemService(Context.CLIPBOARD_SERVICE)
                as ClipboardManager

    clipboard.setPrimaryClip(
        ClipData.newPlainText("VaultX", value)
    )
}
