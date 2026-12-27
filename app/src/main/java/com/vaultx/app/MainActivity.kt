package com.vaultx.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

private val Navy = Color(0xFF07182D)
private val NavyLight = Color(0xFF102B4B)
private val SurfaceDark = Color(0xFF14283E)
private val SurfaceLight = Color(0xFFFFFFFF)
private val BackgroundLight = Color(0xFFF1F5FC)
private val Mint = Color(0xFF00B98B)
private val MintLight = Color(0xFFDDF8EF)
private val Muted = Color(0xFF8B9CAF)
private val Danger = Color(0xFFE94368)

data class VaultEntry(
    val id: Long,
    val title: String,
    val username: String,
    val password: String,
    val website: String
)

private fun generateRecoveryCode(): String {
    val chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    val random = SecureRandom()

    val raw = (1..12).map {
        chars[random.nextInt(chars.length)]
    }.joinToString("")

    return raw.chunked(4).joinToString("-")
}

private fun normalizeRecoveryCode(code: String): String {
    return code.uppercase()
        .filter { it.isLetterOrDigit() }
}

private fun encode(data: ByteArray): String =
    Base64.encodeToString(data, Base64.NO_WRAP)

private fun decode(data: String): ByteArray =
    Base64.decode(data, Base64.NO_WRAP)

private fun deriveKey(password: CharArray, salt: ByteArray): ByteArray {
    val spec = PBEKeySpec(password, salt, 310000, 256)

    return try {
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).encoded
    } finally {
        spec.clearPassword()
    }
}

private fun encryptData(
    key: ByteArray,
    plainText: ByteArray
): ByteArray {
    val nonce = ByteArray(12)
    SecureRandom().nextBytes(nonce)

    val cipher = Cipher.getInstance("AES/GCM/NoPadding")

    cipher.init(
        Cipher.ENCRYPT_MODE,
        SecretKeySpec(key, "AES"),
        GCMParameterSpec(128, nonce)
    )

    return nonce + cipher.doFinal(plainText)
}

private fun decryptData(
    key: ByteArray,
    blob: ByteArray
): ByteArray {
    require(blob.size > 28)

    val cipher = Cipher.getInstance("AES/GCM/NoPadding")

    cipher.init(
        Cipher.DECRYPT_MODE,
        SecretKeySpec(key, "AES"),
        GCMParameterSpec(128, blob.copyOfRange(0, 12))
    )

    return cipher.doFinal(blob.copyOfRange(12, blob.size))
}

class SecureVault(context: Context) {

    private val prefs = context.getSharedPreferences(
        "vaultx_secure_store",
        Context.MODE_PRIVATE
    )

    fun exists(): Boolean {
        return prefs.contains("salt") &&
            prefs.contains("data")
    }

    fun hasRecoveryCode(): Boolean {
        return prefs.contains("recovery_salt") &&
            prefs.contains("recovery_data")
    }

    private fun serialize(entries: List<VaultEntry>): ByteArray {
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

        return json.toString().toByteArray(Charsets.UTF_8)
    }

    private fun deserialize(data: ByteArray): List<VaultEntry> {
        val json = JSONArray(data.toString(Charsets.UTF_8))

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

    fun save(
        password: CharArray,
        entries: List<VaultEntry>,
        recoveryCode: String? = null
    ) {
        val salt = if (exists()) {
            decode(prefs.getString("salt", "")!!)
        } else {
            ByteArray(16).also {
                SecureRandom().nextBytes(it)
            }
        }

        val plain = serialize(entries)
        val key = deriveKey(password, salt)
        val encrypted = encryptData(key, plain)

        val editor = prefs.edit()
            .putString("salt", encode(salt))
            .putString("data", encode(encrypted))

        if (recoveryCode != null) {
            val recoverySalt = ByteArray(16)
            SecureRandom().nextBytes(recoverySalt)

            val normalized = normalizeRecoveryCode(recoveryCode)
            val recoveryKey = deriveKey(
                normalized.toCharArray(),
                recoverySalt
            )

            val recoveryEncrypted = encryptData(
                recoveryKey,
                plain
            )

            editor
                .putString("recovery_salt", encode(recoverySalt))
                .putString("recovery_data", encode(recoveryEncrypted))
        }

        check(editor.commit()) {
            "ذخیره اطلاعات انجام نشد."
        }
    }

    fun load(password: CharArray): List<VaultEntry> {
        val salt = decode(prefs.getString("salt", "")!!)
        val blob = decode(prefs.getString("data", "")!!)

        val key = deriveKey(password, salt)
        val plain = decryptData(key, blob)

        return deserialize(plain)
    }

    fun loadWithRecovery(code: String): List<VaultEntry> {
        require(hasRecoveryCode())

        val salt = decode(
            prefs.getString("recovery_salt", "")!!
        )

        val blob = decode(
            prefs.getString("recovery_data", "")!!
        )

        val normalized = normalizeRecoveryCode(code)

        require(normalized.length == 12)

        val key = deriveKey(
            normalized.toCharArray(),
            salt
        )

        val plain = decryptData(key, blob)

        return deserialize(plain)
    }
}

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            VaultXApp()
        }
    }
}

@Composable
fun VaultXApp() {

    val context = LocalContext.current
    val vault = remember { SecureVault(context) }

    val preferences = remember {
        context.getSharedPreferences(
            "vaultx_preferences",
            Context.MODE_PRIVATE
        )
    }

    var darkMode by remember {
        mutableStateOf(
            preferences.getBoolean("dark_mode", true)
        )
    }

    var unlocked by remember { mutableStateOf(false) }
    var masterPassword by remember { mutableStateOf("") }
    var entries by remember { mutableStateOf(emptyList<VaultEntry>()) }

    var error by remember { mutableStateOf("") }
    var search by remember { mutableStateOf("") }

    var showEditor by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<VaultEntry?>(null) }

    var selectedPage by remember { mutableStateOf(0) }

    var recoveryCodeToShow by remember {
        mutableStateOf<String?>(null)
    }

    var showRecoverySettings by remember {
        mutableStateOf(false)
    }

    var showRecoveryResult by remember {
        mutableStateOf<String?>(null)
    }

    var visiblePasswords by remember {
        mutableStateOf(setOf<Long>())
    }

    val background = if (darkMode) Navy else BackgroundLight
    val surface = if (darkMode) SurfaceDark else SurfaceLight
    val primaryText = if (darkMode) Color.White else Color(0xFF14243A)
    val secondaryText = if (darkMode) Muted else Color(0xFF65758B)

    MaterialTheme(
        colorScheme = if (darkMode) {
            darkColorScheme(
                primary = Mint,
                background = Navy,
                surface = SurfaceDark,
                onSurface = Color.White
            )
        } else {
            lightColorScheme(
                primary = Mint,
                background = BackgroundLight,
                surface = SurfaceLight,
                onSurface = Color(0xFF14243A)
            )
        }
    ) {

        Surface(
            modifier = Modifier.fillMaxSize(),
            color = background
        ) {

            if (!unlocked) {

                LockScreen(
                    exists = vault.exists(),
                    hasRecovery = vault.hasRecoveryCode(),
                    error = error,

                    onCreate = { password ->

                        val newCode = generateRecoveryCode()

                        try {
                            vault.save(
                                password.toCharArray(),
                                emptyList(),
                                newCode
                            )

                            masterPassword = password
                            entries = emptyList()
                            recoveryCodeToShow = newCode
                            error = ""

                        } catch (e: Exception) {
                            error = "ساخت گاوصندوق انجام نشد."
                        }
                    },

                    onUnlock = { password ->

                        try {
                            val loaded = vault.load(
                                password.toCharArray()
                            )

                            masterPassword = password
                            entries = loaded
                            unlocked = true
                            error = ""

                        } catch (e: Exception) {
                            error = "رمز اصلی اشتباه است."
                        }
                    },

                    onRecover = { code, newPassword ->

                        try {
                            val recovered = vault.loadWithRecovery(code)
                            val newCode = generateRecoveryCode()

                            vault.save(
                                newPassword.toCharArray(),
                                recovered,
                                newCode
                            )

                            masterPassword = newPassword
                            entries = recovered
                            showRecoveryResult = newCode
                            unlocked = true
                            error = ""

                        } catch (e: Exception) {
                            error = "کد بازیابی معتبر نیست."
                        }
                    },

                    recoveryCode = recoveryCodeToShow,
                    onFinishCreation = {
                        recoveryCodeToShow = null
                        unlocked = true
                    },

                    darkMode = darkMode,
                    background = background,
                    surface = surface,
                    primaryText = primaryText,
                    secondaryText = secondaryText
                )

            } else {

                Column(
                    Modifier.fillMaxSize()
                ) {

                    VaultHeader(
                        darkMode = darkMode,
                        onLock = {
                            masterPassword = ""
                            entries = emptyList()
                            unlocked = false
                            visiblePasswords = emptySet()
                        }
                    )

                    if (selectedPage == 0) {

                        Column(
                            Modifier
                                .fillMaxSize()
                                .padding(horizontal = 18.dp)
                        ) {

                            Spacer(Modifier.height(18.dp))

                            DashboardCard(
                                count = entries.size,
                                darkMode = darkMode
                            )

                            Spacer(Modifier.height(18.dp))

                            OutlinedTextField(
                                value = search,
                                onValueChange = { search = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = {
                                    Text("جست‌وجوی حساب‌ها...")
                                },
                                leadingIcon = {
                                    Icon(Icons.Default.Search, null)
                                },
                                trailingIcon = {
                                    if (search.isNotEmpty()) {
                                        IconButton(
                                            onClick = { search = "" }
                                        ) {
                                            Icon(
                                                Icons.Default.Close,
                                                null
                                            )
                                        }
                                    }
                                },
                                singleLine = true,
                                shape = RoundedCornerShape(18.dp)
                            )

                            Spacer(Modifier.height(20.dp))

                            Row(
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(
                                    Modifier.weight(1f)
                                ) {
                                    Text(
                                        "حساب‌های من",
                                        fontSize = 21.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = primaryText
                                    )

                                    Text(
                                        "مدیریت رمزهای ذخیره‌شده",
                                        fontSize = 12.sp,
                                        color = secondaryText
                                    )
                                }

                                Button(
                                    onClick = {
                                        editing = null
                                        showEditor = true
                                    },
                                    shape = RoundedCornerShape(15.dp)
                                ) {
                                    Icon(Icons.Default.Add, null)
                                    Text(" افزودن")
                                }
                            }

                            Spacer(Modifier.height(14.dp))

                            val filtered = entries.filter {
                                it.title.contains(search, true) ||
                                    it.username.contains(search, true) ||
                                    it.website.contains(search, true)
                            }

                            if (filtered.isEmpty()) {

                                Box(
                                    Modifier
                                        .fillMaxWidth()
                                        .weight(1f),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Column(
                                        horizontalAlignment = Alignment.CenterHorizontally
                                    ) {
                                        Box(
                                            Modifier
                                                .size(90.dp)
                                                .background(
                                                    if (darkMode) {
                                                        Color(0xFF103C42)
                                                    } else {
                                                        MintLight
                                                    },
                                                    CircleShape
                                                ),
                                            contentAlignment = Alignment.Center
                                        ) {
                                            Icon(
                                                Icons.Default.Key,
                                                null,
                                                tint = Mint,
                                                modifier = Modifier.size(42.dp)
                                            )
                                        }

                                        Spacer(Modifier.height(16.dp))

                                        Text(
                                            if (search.isEmpty()) {
                                                "هنوز حسابی ذخیره نکرده‌ای"
                                            } else {
                                                "حسابی پیدا نشد"
                                            },
                                            color = secondaryText,
                                            fontSize = 15.sp
                                        )
                                    }
                                }

                            } else {

                                LazyColumn(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                    contentPadding = PaddingValues(bottom = 22.dp)
                                ) {

                                    items(
                                        filtered,
                                        key = { it.id }
                                    ) { entry ->

                                        EntryCard(
                                            entry = entry,
                                            revealed = entry.id in visiblePasswords,
                                            darkMode = darkMode,
                                            surface = surface,
                                            primaryText = primaryText,
                                            secondaryText = secondaryText,

                                            onReveal = {
                                                visiblePasswords =
                                                    if (entry.id in visiblePasswords) {
                                                        visiblePasswords - entry.id
                                                    } else {
                                                        visiblePasswords + entry.id
                                                    }
                                            },

                                            onCopy = {
                                                copyToClipboard(context, it)
                                            },

                                            onEdit = {
                                                editing = entry
                                                showEditor = true
                                            },

                                            onDelete = {
                                                entries = entries.filterNot {
                                                    it.id == entry.id
                                                }

                                                vault.save(
                                                    masterPassword.toCharArray(),
                                                    entries
                                                )
                                            }
                                        )
                                    }
                                }
                            }
                        }

                    } else {

                        SettingsScreen(
                            darkMode = darkMode,
                            hasRecovery = vault.hasRecoveryCode(),
                            surface = surface,
                            primaryText = primaryText,
                            secondaryText = secondaryText,

                            onThemeChange = {
                                darkMode = it
                                preferences.edit()
                                    .putBoolean("dark_mode", it)
                                    .apply()
                            },

                            onRecovery = {
                                showRecoverySettings = true
                            },

                            onLock = {
                                masterPassword = ""
                                entries = emptyList()
                                unlocked = false
                            }
                        )
                    }

                    NavigationBar(
                        containerColor = surface
                    ) {

                        NavigationBarItem(
                            selected = selectedPage == 0,
                            onClick = { selectedPage = 0 },
                            icon = {
                                Icon(Icons.Default.Key, null)
                            },
                            label = { Text("رمزها") }
                        )

                        NavigationBarItem(
                            selected = selectedPage == 1,
                            onClick = { selectedPage = 1 },
                            icon = {
                                Icon(Icons.Default.Settings, null)
                            },
                            label = { Text("تنظیمات") }
                        )
                    }
                }
            }
        }
    }

    if (unlocked && showEditor) {

        EntryEditor(
            existing = editing,
            darkMode = darkMode,
            onDismiss = {
                showEditor = false
            },
            onSave = { entry ->

                entries = if (editing == null) {
                    entries + entry
                } else {
                    entries.map {
                        if (it.id == entry.id) entry else it
                    }
                }

                vault.save(
                    masterPassword.toCharArray(),
                    entries
                )

                showEditor = false
            }
        )
    }

    if (unlocked && showRecoverySettings) {

        RecoverySettingsDialog(
            darkMode = darkMode,
            onDismiss = {
                showRecoverySettings = false
            },
            onGenerate = {

                val code = generateRecoveryCode()

                vault.save(
                    masterPassword.toCharArray(),
                    entries,
                    code
                )

                showRecoverySettings = false
                showRecoveryResult = code
            }
        )
    }

    if (showRecoveryResult != null) {

        RecoveryCodeDialog(
            code = showRecoveryResult!!,
            darkMode = darkMode,
            onDismiss = {
                showRecoveryResult = null
            }
        )
    }
}

@Composable
fun VaultHeader(
    darkMode: Boolean,
    onLock: () -> Unit
) {

    Row(
        Modifier
            .fillMaxWidth()
            .background(
                Brush.horizontalGradient(
                    listOf(
                        Color(0xFF08244A),
                        Color(0xFF1453A0)
                    )
                )
            )
            .padding(horizontal = 20.dp, vertical = 20.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {

        Box(
            Modifier
                .size(54.dp)
                .background(
                    Color(0xFF073A56),
                    RoundedCornerShape(16.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                Icons.Default.Security,
                null,
                tint = Mint,
                modifier = Modifier.size(34.dp)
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
                color = Color(0xFFB9D5F3),
                fontSize = 12.sp
            )
        }

        IconButton(onClick = onLock) {
            Icon(
                Icons.Default.Lock,
                null,
                tint = Color.White,
                modifier = Modifier.size(25.dp)
            )
        }
    }
}

@Composable
fun DashboardCard(
    count: Int,
    darkMode: Boolean
) {

    Row(
        Modifier
            .fillMaxWidth()
            .background(
                Brush.horizontalGradient(
                    listOf(
                        Color(0xFF087E70),
                        Color(0xFF00B98B)
                    )
                ),
                RoundedCornerShape(25.dp)
            )
            .padding(22.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {

        Column(Modifier.weight(1f)) {
            Text(
                "گاوصندوق دیجیتال",
                color = Color.White.copy(alpha = 0.85f),
                fontSize = 14.sp
            )

            Spacer(Modifier.height(8.dp))

            Text(
                "حساب‌های ذخیره‌شده",
                color = Color.White,
                fontSize = 13.sp
            )

            Text(
                count.toString(),
                color = Color.White,
                fontSize = 34.sp,
                fontWeight = FontWeight.ExtraBold
            )
        }

        Icon(
            Icons.Default.Security,
            null,
            tint = Color.White.copy(alpha = 0.9f),
            modifier = Modifier.size(65.dp)
        )
    }
}

@Composable
fun EntryCard(
    entry: VaultEntry,
    revealed: Boolean,
    darkMode: Boolean,
    surface: Color,
    primaryText: Color,
    secondaryText: Color,
    onReveal: () -> Unit,
    onCopy: (String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {

    var menu by remember { mutableStateOf(false) }

    Column(
        Modifier
            .fillMaxWidth()
            .background(
                surface,
                RoundedCornerShape(21.dp)
            )
            .padding(16.dp)
    ) {

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {

            Box(
                Modifier
                    .size(45.dp)
                    .background(
                        if (darkMode) Color(0xFF103C42)
                        else MintLight,
                        RoundedCornerShape(14.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Default.Language,
                    null,
                    tint = Mint,
                    modifier = Modifier.size(25.dp)
                )
            }

            Spacer(Modifier.width(12.dp))

            Column(Modifier.weight(1f)) {

                Text(
                    entry.title,
                    color = primaryText,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )

                Text(
                    entry.website.ifBlank { "بدون آدرس سایت" },
                    color = secondaryText,
                    fontSize = 12.sp
                )
            }

            Box {
                IconButton(onClick = { menu = true }) {
                    Icon(
                        Icons.Default.MoreVert,
                        null,
                        tint = secondaryText
                    )
                }

                DropdownMenu(
                    expanded = menu,
                    onDismissRequest = { menu = false }
                ) {

                    DropdownMenuItem(
                        text = { Text("ویرایش حساب") },
                        leadingIcon = {
                            Icon(Icons.Default.Edit, null)
                        },
                        onClick = {
                            menu = false
                            onEdit()
                        }
                    )

                    DropdownMenuItem(
                        text = { Text("حذف حساب") },
                        leadingIcon = {
                            Icon(Icons.Default.Delete, null)
                        },
                        onClick = {
                            menu = false
                            onDelete()
                        }
                    )
                }
            }
        }

        HorizontalDivider(
            Modifier.padding(vertical = 12.dp),
            color = secondaryText.copy(alpha = 0.15f)
        )

        Text(
            "نام کاربری / ایمیل",
            color = secondaryText,
            fontSize = 11.sp
        )

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                entry.username.ifBlank { "ثبت نشده" },
                color = primaryText,
                modifier = Modifier.weight(1f),
                fontSize = 14.sp
            )

            IconButton(
                onClick = { onCopy(entry.username) },
                enabled = entry.username.isNotBlank()
            ) {
                Icon(
                    Icons.Default.ContentCopy,
                    null,
                    tint = secondaryText
                )
            }
        }

        Text(
            "رمز عبور",
            color = secondaryText,
            fontSize = 11.sp
        )

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                if (revealed) entry.password else "••••••••••••",
                color = if (revealed) Mint else primaryText,
                modifier = Modifier.weight(1f),
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )

            IconButton(onClick = onReveal) {
                Icon(
                    if (revealed) Icons.Default.VisibilityOff
                    else Icons.Default.Visibility,
                    null,
                    tint = secondaryText
                )
            }

            IconButton(
                onClick = { onCopy(entry.password) }
            ) {
                Icon(
                    Icons.Default.ContentCopy,
                    null,
                    tint = Mint
                )
            }
        }
    }
}

@Composable
fun LockScreen(
    exists: Boolean,
    hasRecovery: Boolean,
    error: String,
    onCreate: (String) -> Unit,
    onUnlock: (String) -> Unit,
    onRecover: (String, String) -> Unit,
    recoveryCode: String?,
    onFinishCreation: () -> Unit,
    darkMode: Boolean,
    background: Color,
    surface: Color,
    primaryText: Color,
    secondaryText: Color
) {

    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }

    var recoveryMode by remember { mutableStateOf(false) }
    var recoveryInput by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var confirmNewPassword by remember { mutableStateOf("") }

    var localError by remember { mutableStateOf("") }

    if (recoveryCode != null) {

        Column(
            Modifier
                .fillMaxSize()
                .background(background)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {

            Icon(
                Icons.Default.VerifiedUser,
                null,
                tint = Mint,
                modifier = Modifier.size(65.dp)
            )

            Spacer(Modifier.height(18.dp))

            Text(
                "کد بازیابی VaultX",
                color = primaryText,
                fontSize = 23.sp,
                fontWeight = FontWeight.Bold
            )

            Text(
                "این کد را در جای امن ذخیره کن.",
                color = secondaryText,
                fontSize = 13.sp
            )

            Spacer(Modifier.height(22.dp))

            CodeDisplay(
                code = recoveryCode,
                darkMode = darkMode
            )

            Spacer(Modifier.height(12.dp))

            CopyButton(recoveryCode)

            Spacer(Modifier.height(20.dp))

            Text(
                "در صورت فراموشی رمز اصلی، برای بازیابی اطلاعات به این کد نیاز داری. این کد را در اختیار دیگران قرار نده.",
                color = secondaryText,
                textAlign = TextAlign.Center,
                fontSize = 13.sp
            )

            Spacer(Modifier.height(25.dp))

            Button(
                onClick = onFinishCreation,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(55.dp),
                shape = RoundedCornerShape(17.dp)
            ) {
                Text("کد را ذخیره کردم و ادامه می‌دهم")
            }
        }

        return
    }

    Column(
        Modifier
            .fillMaxSize()
            .background(background)
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {

        Box(
            Modifier
                .size(90.dp)
                .background(
                    Brush.linearGradient(
                        listOf(
                            Color(0xFF0A315D),
                            Color(0xFF087E70)
                        )
                    ),
                    RoundedCornerShape(27.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                Icons.Default.Security,
                null,
                tint = Color.White,
                modifier = Modifier.size(52.dp)
            )
        }

        Spacer(Modifier.height(18.dp))

        Text(
            "VaultX",
            color = primaryText,
            fontSize = 33.sp,
            fontWeight = FontWeight.ExtraBold
        )

        Text(
            when {
                recoveryMode -> "بازیابی گاوصندوق"
                exists -> "به گاوصندوق خود وارد شو"
                else -> "یک رمز اصلی قدرتمند بساز"
            },
            color = secondaryText,
            fontSize = 14.sp
        )

        Spacer(Modifier.height(25.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(25.dp),
            colors = CardDefaults.cardColors(
                containerColor = surface
            )
        ) {

            Column(
                Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {

                if (recoveryMode) {

                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = {
                            recoveryInput = it.uppercase()
                                .filter { c -> c.isLetterOrDigit() || c == '-' }
                            localError = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("کد بازیابی") },
                        placeholder = { Text("ABCD-1234-EFGH") },
                        singleLine = true,
                        shape = RoundedCornerShape(15.dp)
                    )

                    OutlinedTextField(
                        value = newPassword,
                        onValueChange = {
                            newPassword = it
                            localError = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("رمز اصلی جدید") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        shape = RoundedCornerShape(15.dp)
                    )

                    OutlinedTextField(
                        value = confirmNewPassword,
                        onValueChange = {
                            confirmNewPassword = it
                            localError = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("تکرار رمز جدید") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        shape = RoundedCornerShape(15.dp)
                    )

                    Button(
                        onClick = {
                            when {
                                recoveryInput.length < 12 ->
                                    localError = "کد بازیابی را کامل وارد کن."

                                newPassword.length < 10 ->
                                    localError = "رمز جدید باید حداقل ۱۰ کاراکتر باشد."

                                newPassword != confirmNewPassword ->
                                    localError = "رمزهای جدید یکسان نیستند."

                                else -> onRecover(
                                    recoveryInput,
                                    newPassword
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(54.dp),
                        shape = RoundedCornerShape(15.dp)
                    ) {
                        Text("بازیابی و ساخت رمز جدید")
                    }

                    TextButton(
                        onClick = {
                            recoveryMode = false
                            localError = ""
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("بازگشت به ورود")
                    }

                } else {

                    OutlinedTextField(
                        value = password,
                        onValueChange = {
                            password = it
                            localError = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = {
                            Text("رمز اصلی")
                        },
                        singleLine = true,
                        visualTransformation = if (visible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(
                                onClick = { visible = !visible }
                            ) {
                                Icon(
                                    if (visible) Icons.Default.VisibilityOff
                                    else Icons.Default.Visibility,
                                    null
                                )
                            }
                        },
                        shape = RoundedCornerShape(15.dp)
                    )

                    if (!exists) {

                        OutlinedTextField(
                            value = confirmation,
                            onValueChange = {
                                confirmation = it
                                localError = ""
                            },
                            modifier = Modifier.fillMaxWidth(),
                            label = {
                                Text("تکرار رمز اصلی")
                            },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            shape = RoundedCornerShape(15.dp)
                        )
                    }

                    if (error.isNotBlank() || localError.isNotBlank()) {
                        Text(
                            error.ifBlank { localError },
                            color = Danger,
                            fontSize = 12.sp
                        )
                    }

                    Button(
                        onClick = {
                            when {
                                password.length < 10 ->
                                    localError = "رمز باید حداقل ۱۰ کاراکتر باشد."

                                !exists && password != confirmation ->
                                    localError = "رمزها یکسان نیستند."

                                !exists -> onCreate(password)

                                else -> onUnlock(password)
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(55.dp),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Text(
                            when {
                                exists -> "ورود به VaultX"
                                else -> "ساخت گاوصندوق"
                            }
                        )
                    }

                    if (exists && hasRecovery) {
                        TextButton(
                            onClick = {
                                recoveryMode = true
                                localError = ""
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                Icons.Default.Key,
                                null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("رمز اصلی را فراموش کرده‌ام")
                        }
                    }
                }

                Text(
                    "اطلاعات رمزگذاری‌شده روی دستگاه ذخیره می‌شوند.",
                    color = secondaryText,
                    fontSize = 11.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        Spacer(Modifier.height(22.dp))

        Text(
            "Developed by Amin",
            color = secondaryText,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
fun SettingsScreen(
    darkMode: Boolean,
    hasRecovery: Boolean,
    surface: Color,
    primaryText: Color,
    secondaryText: Color,
    onThemeChange: (Boolean) -> Unit,
    onRecovery: () -> Unit,
    onLock: () -> Unit
) {

    Column(
        Modifier
            .fillMaxSize()
            .padding(20.dp)
    ) {

        Text(
            "تنظیمات",
            fontSize = 25.sp,
            fontWeight = FontWeight.Bold,
            color = primaryText
        )

        Text(
            "مدیریت و امنیت گاوصندوق",
            color = secondaryText,
            fontSize = 13.sp
        )

        Spacer(Modifier.height(22.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = surface
            )
        ) {

            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(17.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {

                Icon(
                    if (darkMode) Icons.Default.DarkMode
                    else Icons.Default.LightMode,
                    null,
                    tint = Mint
                )

                Spacer(Modifier.width(13.dp))

                Column(Modifier.weight(1f)) {
                    Text(
                        "تم برنامه",
                        color = primaryText,
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        if (darkMode) "حالت تاریک" else "حالت روشن",
                        color = secondaryText,
                        fontSize = 12.sp
                    )
                }

                Switch(
                    checked = darkMode,
                    onCheckedChange = onThemeChange
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        SettingsItem(
            icon = Icons.Default.Key,
            title = "کد بازیابی",
            subtitle = if (hasRecovery) {
                "کد بازیابی فعال است"
            } else {
                "هنوز کد بازیابی ساخته نشده"
            },
            surface = surface,
            primaryText = primaryText,
            secondaryText = secondaryText,
            onClick = onRecovery
        )

        Spacer(Modifier.height(12.dp))

        SettingsItem(
            icon = Icons.Default.Lock,
            title = "قفل کردن گاوصندوق",
            subtitle = "خروج امن از برنامه",
            surface = surface,
            primaryText = primaryText,
            secondaryText = secondaryText,
            onClick = onLock
        )

        Spacer(Modifier.weight(1f))

        Text(
            "VaultX",
            color = secondaryText,
            fontSize = 13.sp,
            modifier = Modifier.fillMaxWidth(),
            textAlign = TextAlign.Center
        )

        Text(
            "Developed by Amin",
            color = secondaryText,
            fontSize = 12.sp,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 5.dp),
            textAlign = TextAlign.Center
        )

        Spacer(Modifier.height(15.dp))
    }
}

@Composable
fun SettingsItem(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    surface: Color,
    primaryText: Color,
    secondaryText: Color,
    onClick: () -> Unit
) {

    Row(
        Modifier
            .fillMaxWidth()
            .background(
                surface,
                RoundedCornerShape(18.dp)
            )
            .clickable(onClick = onClick)
            .padding(17.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {

        Icon(
            icon,
            null,
            tint = Mint,
            modifier = Modifier.size(26.dp)
        )

        Spacer(Modifier.width(14.dp))

        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = primaryText,
                fontWeight = FontWeight.Bold
            )

            Text(
                subtitle,
                color = secondaryText,
                fontSize = 12.sp
            )
        }

        Icon(
            Icons.Default.ChevronLeft,
            null,
            tint = secondaryText
        )
    }
}

@Composable
fun EntryEditor(
    existing: VaultEntry?,
    darkMode: Boolean,
    onDismiss: () -> Unit,
    onSave: (VaultEntry) -> Unit
) {

    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var website by remember { mutableStateOf(existing?.website ?: "") }

    var visible by remember { mutableStateOf(false) }

    val surface = if (darkMode) SurfaceDark else SurfaceLight
    val textColor = if (darkMode) Color.White else Navy

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false
        )
    ) {

        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp),
            shape = RoundedCornerShape(26.dp),
            colors = CardDefaults.cardColors(
                containerColor = surface
            )
        ) {

            Column(
                Modifier.padding(21.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {

                Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {

                    Icon(
                        Icons.Default.Key,
                        null,
                        tint = Mint
                    )

                    Spacer(Modifier.width(10.dp))

                    Text(
                        if (existing == null) "افزودن حساب جدید"
                        else "ویرایش حساب",
                        color = textColor,
                        fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )

                    IconButton(onClick = onDismiss) {
                        Icon(
                            Icons.Default.Close,
                            null,
                            tint = textColor
                        )
                    }
                }

                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("عنوان حساب *") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp)
                )

                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("نام کاربری / ایمیل") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp)
                )

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("رمز عبور *") },
                    singleLine = true,
                    visualTransformation = if (visible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(
                            onClick = { visible = !visible }
                        ) {
                            Icon(
                                if (visible) Icons.Default.VisibilityOff
                                else Icons.Default.Visibility,
                                null
                            )
                        }
                    },
                    shape = RoundedCornerShape(14.dp)
                )

                OutlinedButton(
                    onClick = {
                        password = generateStrongPassword()
                        visible = true
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Default.AutoAwesome, null)
                    Spacer(Modifier.width(7.dp))
                    Text("تولید رمز قدرتمند")
                }

                OutlinedTextField(
                    value = website,
                    onValueChange = { website = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("آدرس سایت") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp)
                )

                Button(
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
                    enabled = title.isNotBlank() && password.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(15.dp)
                ) {
                    Icon(Icons.Default.Save, null)
                    Spacer(Modifier.width(8.dp))
                    Text("ذخیره حساب")
                }
            }
        }
    }
}

@Composable
fun RecoverySettingsDialog(
    darkMode: Boolean,
    onDismiss: () -> Unit,
    onGenerate: () -> Unit
) {

    val surface = if (darkMode) SurfaceDark else SurfaceLight
    val textColor = if (darkMode) Color.White else Navy

    Dialog(
        onDismissRequest = onDismiss
    ) {

        Card(
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(
                containerColor = surface
            )
        ) {

            Column(
                Modifier.padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {

                Icon(
                    Icons.Default.Security,
                    null,
                    tint = Mint,
                    modifier = Modifier.size(38.dp)
                )

                Text(
                    "ساخت کد بازیابی جدید",
                    color = textColor,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold
                )

                Text(
                    "با ساخت کد جدید، کد قبلی باطل می‌شود. کد جدید فقط یک‌بار نمایش داده خواهد شد.",
                    color = if (darkMode) Muted else Color.DarkGray,
                    fontSize = 13.sp
                )

                Button(
                    onClick = onGenerate,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text("تأیید و ساخت کد جدید")
                }

                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("انصراف")
                }
            }
        }
    }
}

@Composable
fun RecoveryCodeDialog(
    code: String,
    darkMode: Boolean,
    onDismiss: () -> Unit
) {

    val surface = if (darkMode) SurfaceDark else SurfaceLight
    val textColor = if (darkMode) Color.White else Navy

    Dialog(
        onDismissRequest = onDismiss
    ) {

        Card(
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(
                containerColor = surface
            )
        ) {

            Column(
                Modifier.padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {

                Icon(
                    Icons.Default.VerifiedUser,
                    null,
                    tint = Mint,
                    modifier = Modifier.size(43.dp)
                )

                Text(
                    "کد بازیابی جدید",
                    color = textColor,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )

                CodeDisplay(
                    code = code,
                    darkMode = darkMode
                )

                CopyButton(code)

                Text(
                    "این کد را در یک جای امن ذخیره کن. در صورت فراموشی رمز اصلی، برای بازیابی اطلاعات به آن نیاز داری.",
                    color = if (darkMode) Muted else Color.DarkGray,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )

                Button(
                    onClick = onDismiss,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text("متوجه شدم")
                }
            }
        }
    }
}

@Composable
fun CodeDisplay(
    code: String,
    darkMode: Boolean
) {

    Text(
        code,
        modifier = Modifier
            .fillMaxWidth()
            .background(
                if (darkMode) Color(0xFF0B3A3B)
                else MintLight,
                RoundedCornerShape(14.dp)
            )
            .padding(17.dp),
        color = if (darkMode) Mint else Color(0xFF087E70),
        fontSize = 21.sp,
        fontWeight = FontWeight.ExtraBold,
        textAlign = TextAlign.Center
    )
}

@Composable
fun CopyButton(code: String) {

    val context = LocalContext.current

    OutlinedButton(
        onClick = {
            copyToClipboard(context, code)
        },
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(13.dp)
    ) {
        Icon(
            Icons.Default.ContentCopy,
            null
        )

        Spacer(Modifier.width(8.dp))

        Text("کپی کد بازیابی")
    }
}

fun generateStrongPassword(): String {

    val chars =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%&*_-+"

    val random = SecureRandom()

    return (1..20).map {
        chars[random.nextInt(chars.length)]
    }.joinToString("")
}

fun copyToClipboard(
    context: Context,
    value: String
) {

    val clipboard =
        context.getSystemService(Context.CLIPBOARD_SERVICE)
                as ClipboardManager

    clipboard.setPrimaryClip(
        ClipData.newPlainText("VaultX", value)
    )
}
