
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
import androidx.compose.ui.graphics.Brush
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

    fun changeMasterPassword(oldPassword: String, newPassword: String): String {
        val entries = load(oldPassword.toCharArray())
        val random = SecureRandom()
        val newSalt = ByteArray(16).also { random.nextBytes(it) }
        val dataNonce = ByteArray(12).also { random.nextBytes(it) }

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

        val dataCipher = Cipher.getInstance("AES/GCM/NoPadding")
        dataCipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(deriveKey(newPassword.toCharArray(), newSalt), "AES"),
            GCMParameterSpec(128, dataNonce)
        )
        val encryptedEntries = dataNonce + dataCipher.doFinal(json.toString().toByteArray(Charsets.UTF_8))

        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val rawCode = buildString {
            repeat(16) { append(alphabet[random.nextInt(alphabet.length)]) }
        }
        val recoverySalt = ByteArray(16).also { random.nextBytes(it) }
        val recoveryNonce = ByteArray(12).also { random.nextBytes(it) }
        val recoveryCipher = Cipher.getInstance("AES/GCM/NoPadding")
        recoveryCipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(deriveRecoveryKey(rawCode, recoverySalt), "AES"),
            GCMParameterSpec(128, recoveryNonce)
        )
        val encryptedPassword = recoveryCipher.doFinal(newPassword.toByteArray(Charsets.UTF_8))

        // Commit the new data key and its matching recovery record together.
        check(
            prefs.edit()
                .putString("salt", encode(newSalt))
                .putString("data", encode(encryptedEntries))
                .putString("recovery_salt", encode(recoverySalt))
                .putString("recovery_data", encode(recoveryNonce + encryptedPassword))
                .commit()
        ) { "ذخیره رمز جدید انجام نشد." }

        return rawCode.chunked(4).joinToString("-")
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

private data class VaultColors(
    val background: Color,
    val surface: Color,
    val surfaceAlt: Color,
    val primary: Color,
    val primarySoft: Color,
    val accent: Color,
    val text: Color,
    val muted: Color,
    val outline: Color,
    val danger: Color,
    val dangerSoft: Color,
    val headerStart: Color,
    val headerEnd: Color
)

private fun vaultColors(dark: Boolean) = if (dark) {
    VaultColors(
        background = Color(0xFF091525),
        surface = Color(0xFF14243A),
        surfaceAlt = Color(0xFF1B304A),
        primary = Color(0xFF19B889),
        primarySoft = Color(0xFF123D37),
        accent = Color(0xFF75B8FF),
        text = Color(0xFFF1F5FC),
        muted = Color(0xFFA4B2C6),
        outline = Color(0xFF30445E),
        danger = Color(0xFFFF6480),
        dangerSoft = Color(0xFF3B2030),
        headerStart = Color(0xFF071B36),
        headerEnd = Color(0xFF123F80)
    )
} else {
    VaultColors(
        background = Color(0xFFF2F6FC),
        surface = Color.White,
        surfaceAlt = Color(0xFFEAF0F8),
        primary = Color(0xFF078B69),
        primarySoft = Color(0xFFDDF6EB),
        accent = Color(0xFF1765B5),
        text = Color(0xFF14243A),
        muted = Color(0xFF718096),
        outline = Color(0xFFD8E1EC),
        danger = Color(0xFFE04463),
        dangerSoft = Color(0xFFFFE8ED),
        headerStart = Color(0xFF0B2B55),
        headerEnd = Color(0xFF1763B8)
    )
}

@Composable
fun VaultXApp() {
    val context = LocalContext.current
    val prefs = remember {
        context.getSharedPreferences("vaultx_preferences", Context.MODE_PRIVATE)
    }
    val vault = remember { SecureVault(context) }
    var darkTheme by remember { mutableStateOf(prefs.getBoolean("dark_theme", false)) }
    val colors = vaultColors(darkTheme)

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
        colorScheme = if (darkTheme) darkColorScheme(
            primary = colors.primary,
            secondary = colors.accent,
            background = colors.background,
            surface = colors.surface,
            onBackground = colors.text,
            onSurface = colors.text,
            error = colors.danger
        ) else lightColorScheme(
            primary = colors.primary,
            secondary = colors.accent,
            background = colors.background,
            surface = colors.surface,
            onBackground = colors.text,
            onSurface = colors.text,
            error = colors.danger
        )
    ) {
        Surface(Modifier.fillMaxSize(), color = colors.background) {
            if (!unlocked) {
                LockScreen(
                    exists = vault.exists(),
                    error = error,
                    colors = colors,
                    darkTheme = darkTheme,
                    onToggleTheme = {
                        darkTheme = !darkTheme
                        prefs.edit().putBoolean("dark_theme", darkTheme).apply()
                    },
                    onUnlock = { password ->
                        try {
                            val loaded = vault.load(password.toCharArray())
                            masterPassword = password
                            entries = loaded
                            unlocked = true
                            error = ""
                        } catch (_: Exception) {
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
                    onRecover = { code -> vault.recoverMasterPassword(code) },
                    onResetPassword = { oldPassword, newPassword ->
                        vault.changeMasterPassword(oldPassword, newPassword)
                    }
                )
            } else {
                VaultHome(
                    entries = entries,
                    search = search,
                    onSearchChange = { search = it },
                    visiblePasswords = visiblePasswords,
                    onTogglePassword = { id ->
                        visiblePasswords = if (id in visiblePasswords) {
                            visiblePasswords - id
                        } else {
                            visiblePasswords + id
                        }
                    },
                    onCopy = { copyToClipboard(context, it) },
                    onAdd = {
                        editing = null
                        showEditor = true
                    },
                    onEdit = {
                        editing = it
                        showEditor = true
                    },
                    onDelete = { entry ->
                        val updated = entries.filterNot { it.id == entry.id }
                        entries = updated
                        visiblePasswords = visiblePasswords - entry.id
                        vault.save(masterPassword.toCharArray(), updated)
                    },
                    onLock = {
                        masterPassword = ""
                        entries = emptyList()
                        recoveryCodeForExisting = ""
                        unlocked = false
                    },
                    onToggleTheme = {
                        darkTheme = !darkTheme
                        prefs.edit().putBoolean("dark_theme", darkTheme).apply()
                    },
                    darkTheme = darkTheme,
                    colors = colors,
                    recoveryCode = recoveryCodeForExisting,
                    recoveryBusy = recoveryBusy,
                    onCreateRecovery = {
                        if (!recoveryBusy) {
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
                    },
                    onDismissRecovery = { recoveryCodeForExisting = "" }
                )

                if (showEditor) {
                    EntryEditor(
                        existing = editing,
                        colors = colors,
                        onDismiss = { showEditor = false },
                        onSave = { entry ->
                            val updated = if (editing == null) {
                                entries + entry
                            } else {
                                entries.map { if (it.id == entry.id) entry else it }
                            }
                            entries = updated
                            vault.save(masterPassword.toCharArray(), updated)
                            showEditor = false
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultHeader(
    colors: VaultColors,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onLock: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                Brush.horizontalGradient(listOf(colors.headerStart, colors.headerEnd)),
                RoundedCornerShape(bottomStart = 28.dp, bottomEnd = 28.dp)
            )
            .padding(horizontal = 20.dp, vertical = 18.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(54.dp)
                .background(Color.White.copy(alpha = 0.13f), RoundedCornerShape(17.dp)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                Icons.Default.Shield,
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(31.dp)
            )
        }
        Spacer(Modifier.width(13.dp))
        Column(Modifier.weight(1f)) {
            Text(
                "VaultX",
                color = Color.White,
                fontSize = 25.sp,
                fontWeight = FontWeight.ExtraBold
            )
            Text(
                "مدیریت امن رمزهای عبور",
                color = Color.White.copy(alpha = 0.78f),
                fontSize = 12.sp
            )
        }
        IconButton(onClick = onToggleTheme) {
            Icon(
                if (darkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                contentDescription = "تغییر پوسته",
                tint = Color.White
            )
        }
        if (onLock != null) {
            IconButton(onClick = onLock) {
                Icon(Icons.Default.Lock, contentDescription = "قفل برنامه", tint = Color.White)
            }
        }
    }
}

@Composable
private fun VaultHome(
    entries: List<VaultEntry>,
    search: String,
    onSearchChange: (String) -> Unit,
    visiblePasswords: Set<Long>,
    onTogglePassword: (Long) -> Unit,
    onCopy: (String) -> Unit,
    onAdd: () -> Unit,
    onEdit: (VaultEntry) -> Unit,
    onDelete: (VaultEntry) -> Unit,
    onLock: () -> Unit,
    onToggleTheme: () -> Unit,
    darkTheme: Boolean,
    colors: VaultColors,
    recoveryCode: String,
    recoveryBusy: Boolean,
    onCreateRecovery: () -> Unit,
    onDismissRecovery: () -> Unit
) {
    val context = LocalContext.current
    val filtered = entries.filter {
        it.title.contains(search, true) ||
            it.username.contains(search, true) ||
            it.website.contains(search, true)
    }

    Column(Modifier.fillMaxSize()) {
        VaultHeader(colors, darkTheme, onToggleTheme, onLock)

        Column(
            Modifier
                .fillMaxSize()
                .padding(horizontal = 18.dp)
        ) {
            Spacer(Modifier.height(18.dp))

            Row(
                Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.horizontalGradient(
                            listOf(colors.primarySoft, colors.surfaceAlt)
                        ),
                        RoundedCornerShape(24.dp)
                    )
                    .padding(18.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text("گاوصندوق من", color = colors.text, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(5.dp))
                    Text(
                        "${entries.size} حساب ذخیره‌شده",
                        color = colors.muted,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.VerifiedUser, null, tint = colors.primary, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("اطلاعات با رمزنگاری محافظت می‌شوند", color = colors.primary, fontSize = 11.sp)
                    }
                }
                Box(
                    Modifier
                        .size(66.dp)
                        .background(colors.primary.copy(alpha = 0.14f), RoundedCornerShape(21.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Default.Security, null, tint = colors.primary, modifier = Modifier.size(38.dp))
                }
            }

            Spacer(Modifier.height(17.dp))

            OutlinedTextField(
                value = search,
                onValueChange = onSearchChange,
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("جست‌وجوی سایت، حساب یا نام کاربری") },
                leadingIcon = { Icon(Icons.Default.Search, null, tint = colors.muted) },
                trailingIcon = {
                    if (search.isNotEmpty()) {
                        IconButton(onClick = { onSearchChange("") }) {
                            Icon(Icons.Default.Close, "پاک کردن", tint = colors.muted)
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(17.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.outline,
                    focusedContainerColor = colors.surface,
                    unfocusedContainerColor = colors.surface,
                    focusedTextColor = colors.text,
                    unfocusedTextColor = colors.text,
                    focusedPlaceholderColor = colors.muted,
                    unfocusedPlaceholderColor = colors.muted,
                    cursorColor = colors.primary
                )
            )

            Spacer(Modifier.height(18.dp))

            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("رمزهای ذخیره‌شده", color = colors.text, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text("اطلاعات ورود حساب‌هایت را مدیریت کن", color = colors.muted, fontSize = 12.sp)
                }
                FilledTonalButton(
                    onClick = onCreateRecovery,
                    enabled = !recoveryBusy,
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = colors.surfaceAlt,
                        contentColor = colors.primary
                    )
                ) {
                    if (recoveryBusy) {
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Default.Key, null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("کد بازیابی")
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            if (filtered.isEmpty()) {
                Box(
                    Modifier.weight(1f).fillMaxWidth(),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Box(
                            Modifier
                                .size(86.dp)
                                .background(colors.primarySoft, RoundedCornerShape(28.dp)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                if (search.isBlank()) Icons.Default.Key else Icons.Default.SearchOff,
                                null,
                                tint = colors.primary,
                                modifier = Modifier.size(42.dp)
                            )
                        }
                        Spacer(Modifier.height(15.dp))
                        Text(
                            if (search.isBlank()) "هنوز رمزی ذخیره نکرده‌ای" else "موردی پیدا نشد",
                            color = colors.text,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(Modifier.height(5.dp))
                        Text(
                            if (search.isBlank()) "با دکمه افزودن، اولین حساب خودت را ثبت کن." else "عبارت دیگری را جست‌وجو کن.",
                            color = colors.muted,
                            fontSize = 12.sp
                        )
                        if (search.isBlank()) {
                            Spacer(Modifier.height(15.dp))
                            Button(
                                onClick = onAdd,
                                shape = RoundedCornerShape(16.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                            ) {
                                Icon(Icons.Default.Add, null)
                                Spacer(Modifier.width(6.dp))
                                Text("افزودن اولین رمز")
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 22.dp)
                ) {
                    items(filtered, key = { it.id }) { entry ->
                        EntryCard(
                            entry = entry,
                            revealed = entry.id in visiblePasswords,
                            colors = colors,
                            onReveal = { onTogglePassword(entry.id) },
                            onCopy = onCopy,
                            onEdit = { onEdit(entry) },
                            onDelete = { onDelete(entry) }
                        )
                    }
                }
            }
        }
    }

    if (recoveryCode.isNotBlank()) {
        AlertDialog(
            onDismissRequest = onDismissRecovery,
            icon = { Icon(Icons.Default.Key, null, tint = colors.primary) },
            title = { Text("کد بازیابی جدید", color = colors.text, fontWeight = FontWeight.Bold) },
            text = {
                Column {
                    Text(
                        "این کد را در جای امن ذخیره کن. با ساخت کد جدید، کد قبلی دیگر معتبر نیست.",
                        color = colors.muted,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = recoveryCode,
                        onValueChange = {},
                        readOnly = true,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        trailingIcon = {
                            IconButton(onClick = { copyToClipboard(context, recoveryCode) }) {
                                Icon(Icons.Default.ContentCopy, "کپی کد", tint = colors.primary)
                            }
                        },
                        colors = vaultFieldColors(colors)
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = onDismissRecovery) { Text("متوجه شدم", color = colors.primary) }
            },
            containerColor = colors.surface
        )
    }
}

@Composable
private fun EntryCard(
    entry: VaultEntry,
    revealed: Boolean,
    colors: VaultColors,
    onReveal: () -> Unit,
    onCopy: (String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    Column(
        Modifier
            .fillMaxWidth()
            .background(colors.surface, RoundedCornerShape(22.dp))
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .size(48.dp)
                    .background(colors.primarySoft, RoundedCornerShape(16.dp)),
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Default.Language, null, tint = colors.primary, modifier = Modifier.size(25.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(entry.title, color = colors.text, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                if (entry.website.isNotBlank()) {
                    Text(entry.website, color = colors.muted, fontSize = 12.sp, maxLines = 1)
                } else {
                    Text("حساب ذخیره‌شده", color = colors.muted, fontSize = 12.sp)
                }
            }
            Box {
                IconButton(onClick = { menu = true }) {
                    Icon(Icons.Default.MoreVert, null, tint = colors.muted)
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text("ویرایش") },
                        leadingIcon = { Icon(Icons.Default.Edit, null) },
                        onClick = { menu = false; onEdit() }
                    )
                    DropdownMenuItem(
                        text = { Text("حذف") },
                        leadingIcon = { Icon(Icons.Default.DeleteOutline, null, tint = colors.danger) },
                        onClick = { menu = false; onDelete() }
                    )
                }
            }
        }

        Spacer(Modifier.height(13.dp))
        HorizontalDivider(color = colors.outline.copy(alpha = 0.65f))
        Spacer(Modifier.height(10.dp))

        Text("نام کاربری / ایمیل", color = colors.muted, fontSize = 11.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                entry.username.ifBlank { "ثبت نشده" },
                color = colors.text,
                fontSize = 14.sp,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = { if (entry.username.isNotBlank()) onCopy(entry.username) }) {
                Icon(Icons.Default.ContentCopy, "کپی نام کاربری", tint = colors.muted)
            }
        }

        Text("رمز عبور", color = colors.muted, fontSize = 11.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (revealed) entry.password else "••••••••••••",
                color = colors.text,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = onReveal) {
                Icon(
                    if (revealed) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                    "نمایش یا مخفی کردن رمز",
                    tint = colors.primary
                )
            }
            IconButton(onClick = { onCopy(entry.password) }) {
                Icon(Icons.Default.ContentCopy, "کپی رمز", tint = colors.primary)
            }
        }
    }
}

@Composable
private fun LockScreen(
    exists: Boolean,
    error: String,
    colors: VaultColors,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onUnlock: (String) -> Unit,
    onCreateVault: (String) -> String,
    onCreated: (String) -> Unit,
    onRecover: (String) -> String,
    onResetPassword: (String, String) -> String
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
    var recoveredMasterPassword by remember { mutableStateOf("") }
    var newMasterPassword by remember { mutableStateOf("") }
    var confirmNewMasterPassword by remember { mutableStateOf("") }
    var replacementRecoveryCode by remember { mutableStateOf("") }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        VaultHeader(colors = colors, darkTheme = darkTheme, onToggleTheme = onToggleTheme)
        Box(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 24.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                Modifier.fillMaxWidth()
                    .background(colors.surface, RoundedCornerShape(28.dp))
                    .padding(horizontal = 22.dp, vertical = 26.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    Modifier.size(76.dp).background(colors.primarySoft, RoundedCornerShape(24.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Default.Shield, null, tint = colors.primary, modifier = Modifier.size(42.dp))
                }
                Spacer(Modifier.height(15.dp))
                Text("VaultX", color = colors.text, fontSize = 27.sp, fontWeight = FontWeight.ExtraBold)
                Spacer(Modifier.height(5.dp))
                Text(
                    when {
                        recoveredMasterPassword.isNotBlank() -> "برای ادامه، رمز اصلی جدید تعیین کن"
                        exists -> "برای ورود، رمز اصلی را وارد کن"
                        else -> "برای گاوصندوق خود یک رمز اصلی بساز"
                    },
                    color = colors.muted, fontSize = 13.sp
                )
                Spacer(Modifier.height(24.dp))

                if (recoveredMasterPassword.isNotBlank()) {
                    if (replacementRecoveryCode.isBlank()) {
                        Text(
                            "بازیابی موفق بود. برای اینکه دفعات بعد بتوانی با رمز جدید وارد شوی، تعیین رمز جدید ضروری است.",
                            color = colors.muted, fontSize = 13.sp,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(14.dp))
                        OutlinedTextField(
                            value = newMasterPassword,
                            onValueChange = { newMasterPassword = it; localError = "" },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("رمز اصلی جدید") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            shape = RoundedCornerShape(16.dp),
                            colors = vaultFieldColors(colors)
                        )
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = confirmNewMasterPassword,
                            onValueChange = { confirmNewMasterPassword = it; localError = "" },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("تکرار رمز اصلی جدید") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            shape = RoundedCornerShape(16.dp),
                            colors = vaultFieldColors(colors)
                        )
                        if (localError.isNotBlank()) {
                            Text(localError, color = colors.danger, fontSize = 12.sp,
                                modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
                        }
                        Spacer(Modifier.height(16.dp))
                        Button(
                            onClick = {
                                when {
                                    newMasterPassword.length < 10 -> localError = "رمز جدید باید حداقل ۱۰ کاراکتر باشد."
                                    newMasterPassword != confirmNewMasterPassword -> localError = "رمزهای جدید یکسان نیستند."
                                    busy -> Unit
                                    else -> {
                                        busy = true
                                        localError = ""
                                        scope.launch {
                                            try {
                                                replacementRecoveryCode = withContext(Dispatchers.IO) {
                                                    onResetPassword(recoveredMasterPassword, newMasterPassword)
                                                }
                                            } catch (e: Exception) {
                                                localError = e.message ?: "تغییر رمز اصلی انجام نشد. دوباره تلاش کن."
                                            } finally {
                                                busy = false
                                            }
                                        }
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(54.dp),
                            enabled = !busy,
                            shape = RoundedCornerShape(16.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                        ) {
                            if (busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = Color.White)
                            else Text("ثبت رمز جدید")
                        }
                    } else {
                        Column(
                            Modifier.fillMaxWidth()
                                .background(colors.primarySoft, RoundedCornerShape(18.dp))
                                .padding(14.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Key, null, tint = colors.primary)
                                Spacer(Modifier.width(7.dp))
                                Text("کد بازیابی جدید", color = colors.primary, fontWeight = FontWeight.Bold)
                            }
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = replacementRecoveryCode, onValueChange = {}, readOnly = true,
                                singleLine = true, modifier = Modifier.fillMaxWidth(),
                                trailingIcon = {
                                    IconButton(onClick = { copyToClipboard(context, replacementRecoveryCode) }) {
                                        Icon(Icons.Default.ContentCopy, "کپی کد بازیابی", tint = colors.primary)
                                    }
                                },
                                colors = vaultFieldColors(colors)
                            )
                            Spacer(Modifier.height(8.dp))
                            Text(
                                "کد قبلی دیگر معتبر نیست. کد جدید را در جای امن ذخیره کن؛ برای بازیابی‌های بعدی به آن نیاز داری.",
                                color = colors.text, fontSize = 12.sp
                            )
                            Spacer(Modifier.height(12.dp))
                            Button(
                                onClick = { onUnlock(newMasterPassword) },
                                modifier = Modifier.fillMaxWidth().height(52.dp),
                                shape = RoundedCornerShape(15.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                            ) { Text("کد را ذخیره کردم؛ ورود به VaultX") }
                        }
                    }
                } else if (recoveryCode.isNotBlank()) {
                    Column(
                        Modifier.fillMaxWidth()
                            .background(colors.primarySoft, RoundedCornerShape(18.dp)).padding(14.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Key, null, tint = colors.primary)
                            Spacer(Modifier.width(7.dp))
                            Text("کد بازیابی گاوصندوق", color = colors.primary, fontWeight = FontWeight.Bold)
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = recoveryCode, onValueChange = {}, readOnly = true,
                            singleLine = true, modifier = Modifier.fillMaxWidth(),
                            trailingIcon = {
                                IconButton(onClick = { copyToClipboard(context, recoveryCode) }) {
                                    Icon(Icons.Default.ContentCopy, "کپی کد بازیابی", tint = colors.primary)
                                }
                            },
                            colors = vaultFieldColors(colors)
                        )
                        Spacer(Modifier.height(7.dp))
                        Text(
                            "این کد را در جای امن ذخیره کن. اگر رمز اصلی را فراموش کنی، برای بازیابی دسترسی به آن نیاز داری. کد را در اختیار دیگران قرار نده.",
                            color = colors.text, fontSize = 12.sp
                        )
                        Spacer(Modifier.height(12.dp))
                        Button(
                            onClick = { onCreated(password) },
                            modifier = Modifier.fillMaxWidth().height(52.dp),
                            enabled = !busy, shape = RoundedCornerShape(15.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                        ) { Text("کد را ذخیره کردم؛ ورود به VaultX") }
                    }
                } else {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; localError = "" },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("رمز اصلی") }, singleLine = true,
                        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { visible = !visible }) {
                                Icon(if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                            }
                        },
                        shape = RoundedCornerShape(16.dp), colors = vaultFieldColors(colors)
                    )
                    if (!exists) {
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = confirmation,
                            onValueChange = { confirmation = it; localError = "" },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("تکرار رمز اصلی") }, singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            shape = RoundedCornerShape(16.dp), colors = vaultFieldColors(colors)
                        )
                    }
                    if (error.isNotBlank() || localError.isNotBlank()) {
                        Text(error.ifBlank { localError }, color = colors.danger, fontSize = 12.sp,
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
                    }
                    Spacer(Modifier.height(18.dp))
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
                                            recoveryCode = withContext(Dispatchers.IO) { onCreateVault(password) }
                                        } catch (e: Exception) {
                                            localError = e.message ?: "ساخت کد بازیابی ناموفق بود."
                                        } finally { busy = false }
                                    }
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(54.dp),
                        shape = RoundedCornerShape(16.dp), enabled = !busy,
                        colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                    ) {
                        if (busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = Color.White)
                        else Text(if (exists) "ورود به گاوصندوق" else "ساخت گاوصندوق", fontSize = 15.sp)
                    }
                    if (exists) {
                        TextButton(onClick = { showRecoveryInput = !showRecoveryInput }) {
                            Text("رمز اصلی را فراموش کرده‌ای؟ بازیابی با کد", color = colors.accent)
                        }
                        if (showRecoveryInput) {
                            OutlinedTextField(
                                value = recoveryInput,
                                onValueChange = { recoveryInput = it.uppercase(); localError = "" },
                                modifier = Modifier.fillMaxWidth(),
                                label = { Text("کد بازیابی") }, singleLine = true,
                                shape = RoundedCornerShape(16.dp), colors = vaultFieldColors(colors)
                            )
                            Button(
                                onClick = {
                                    if (recoveryInput.isBlank() || busy) return@Button
                                    busy = true
                                    localError = ""
                                    scope.launch {
                                        try {
                                            recoveredMasterPassword = withContext(Dispatchers.IO) { onRecover(recoveryInput) }
                                            showRecoveryInput = false
                                            password = ""
                                        } catch (_: Exception) {
                                            localError = "کد بازیابی اشتباه است یا برای این گاوصندوق ثبت نشده."
                                        } finally { busy = false }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(), enabled = !busy,
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent)
                            ) { Text("تأیید کد بازیابی") }
                        }
                    }
                }
                Spacer(Modifier.height(17.dp))
                Text("اطلاعات رمزگذاری‌شده روی همین دستگاه ذخیره می‌شوند.", color = colors.muted, fontSize = 11.sp)
            }
        }
    }
}

@Composable
private fun EntryEditor(
    existing: VaultEntry?,
    colors: VaultColors,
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
        icon = {
            Box(
                Modifier.size(48.dp).background(colors.primarySoft, RoundedCornerShape(15.dp)),
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Default.Key, null, tint = colors.primary)
            }
        },
        title = {
            Text(
                if (existing == null) "افزودن حساب جدید" else "ویرایش حساب",
                color = colors.text,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    title,
                    { title = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("عنوان حساب *") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    colors = vaultFieldColors(colors)
                )
                OutlinedTextField(
                    username,
                    { username = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("نام کاربری / ایمیل") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    colors = vaultFieldColors(colors)
                )
                OutlinedTextField(
                    password,
                    { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("رمز عبور *") },
                    singleLine = true,
                    visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { visible = !visible }) {
                            Icon(if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                        }
                    },
                    shape = RoundedCornerShape(14.dp),
                    colors = vaultFieldColors(colors)
                )
                TextButton(
                    onClick = { password = generateStrongPassword() },
                    colors = ButtonDefaults.textButtonColors(contentColor = colors.primary)
                ) {
                    Icon(Icons.Default.AutoAwesome, null)
                    Spacer(Modifier.width(5.dp))
                    Text("تولید رمز قدرتمند")
                }
                OutlinedTextField(
                    website,
                    { website = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("آدرس سایت یا برنامه") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    colors = vaultFieldColors(colors)
                )
            }
        },
        confirmButton = {
            Button(
                enabled = title.isNotBlank() && password.isNotBlank(),
                onClick = {
                    onSave(
                        VaultEntry(
                            existing?.id ?: System.currentTimeMillis(),
                            title.trim(),
                            username.trim(),
                            password,
                            website.trim()
                        )
                    )
                },
                colors = ButtonDefaults.buttonColors(containerColor = colors.primary),
                shape = RoundedCornerShape(13.dp)
            ) {
                Text("ذخیره")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, colors = ButtonDefaults.textButtonColors(contentColor = colors.muted)) {
                Text("انصراف")
            }
        },
        containerColor = colors.surface,
        titleContentColor = colors.text,
        textContentColor = colors.text
    )
}

@Composable
private fun vaultFieldColors(colors: VaultColors) = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = colors.primary,
    unfocusedBorderColor = colors.outline,
    focusedLabelColor = colors.primary,
    unfocusedLabelColor = colors.muted,
    focusedTextColor = colors.text,
    unfocusedTextColor = colors.text,
    cursorColor = colors.primary,
    focusedContainerColor = colors.surface,
    unfocusedContainerColor = colors.surface,
    focusedPlaceholderColor = colors.muted,
    unfocusedPlaceholderColor = colors.muted
)

fun generateStrongPassword(): String {
    val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%&*_-+"
    val random = SecureRandom()
    return (1..20).map { chars[random.nextInt(chars.length)] }.joinToString("")
}

fun copyToClipboard(context: Context, value: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText("VaultX", value))
}
