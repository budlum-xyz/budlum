package network.budlum.validator.garden

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.budlum.validator.R
import org.json.JSONArray
import org.json.JSONObject
import uniffi.budlum_garden_ffi.GardenAnswer
import uniffi.budlum_garden_ffi.GardenPhone
import uniffi.budlum_garden_ffi.SelfTestStep

/** Somebody the chain knows about in the active Garden. */
data class Person(
    val key: String,
    val name: String,
    val state: String,
    val isMe: Boolean,
) {
    val waiting: Boolean get() = state == "Waiting"
    val active: Boolean get() = state == "Active"

    /** The short form shown in lists, matching the Figma account rows. */
    val shortKey: String
        get() = if (key.length > 16) key.take(7) + "..." + key.takeLast(7) else key
}

/** One line of the conversation, as verified from the chain or optimistically pending. */
data class ChatLine(
    val id: String,
    val author: String,
    val who: String,
    val text: String?,
    val caption: String,
    val mime: String,
    val size: Int,
    val height: Long,
    val heldHere: Boolean,
    val verified: Boolean = false,
    val picture: androidx.compose.ui.graphics.ImageBitmap? = null,
    val sending: Boolean = false,
    /** What the chain filed it as: `message`, `post` or `image`. */
    val kind: String = GardenLogic.KIND_MESSAGE,
) {
    val isFile: Boolean get() = !mime.startsWith("text/") || picture != null
}

/** Complete observable UI state for Budlum Garden screens. */
data class GardenState(
    val status: String = "",
    val record: String = "",
    val preview: String = "",
    val previewRecord: String = "",
    val feed: String = "",
    val fetched: String = "",
    val busy: Boolean = false,
    val message: String = "",
    val selfTest: List<SelfTestStep> = emptyList(),
    val selfTestMs: Long = 0,
    val readiness: Readiness = Readiness(
        notifications = false,
        batteryUnrestricted = true,
        camera = false,
        batteryPath = "",
        batteryFamily = "",
    ),
    val messages: List<ChatLine> = emptyList(),
    /** What the group shared rather than said: posts and pictures, newest first. */
    val posts: List<ChatLine> = emptyList(),
    val myKey: String = "",
    val aloneHere: Boolean = true,
    val people: List<Person> = emptyList(),
    val waitingForHost: Boolean = false,
    val iAmHost: Boolean = false,
    val code: String = "",
    val codeSecondsLeft: Long = 0,
    val walletExists: Boolean = false,
    val walletAddress: String = "",
    val mnemonic: List<String> = emptyList(),
    val walletUnlocked: Boolean = false,
    val walletLoaded: Boolean = false,
    val resumeChecked: Boolean = false,
    val canReturn: Boolean = false,
    val pendingJoinLink: String = "",
    val clipboardInvite: String = "",
    val dismissedClipboardInvite: String = "",
) {
    val waitingCount: Int get() = people.count { it.waiting }
    val seated: Boolean get() = GardenLogic.isGardenSeated(status)
}

/**
 * Coordinates the native Budlum Garden validator core with the Compose UI.
 *
 * Every FFI call runs off the main thread on `Dispatchers.IO`, failures stay
 * visible to the user, and wallet / readiness state is never wiped when
 * stepping out of a Garden.
 */
class GardenModel(
    context: Context,
    private val scope: CoroutineScope,
) {
    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences(UI_PREFS, Context.MODE_PRIVATE)

    private val phone: GardenPhone by lazy { GardenHolder.phone(app) }

    var state by mutableStateOf(GardenState())
        private set

    /** The active floor skin, persisted as a non-secret UI preference. */
    var skin by mutableStateOf(Skin.fromName(prefs.getString(PREF_SKIN, null)))
        private set

    fun selectSkin(next: Skin) {
        if (skin == next) return
        skin = next
        prefs.edit().putString(PREF_SKIN, next.name).apply()
    }

    /** Name this phone announces when founding or joining a Garden. */
    private val name: String
        get() = listOf(android.os.Build.MANUFACTURER, android.os.Build.MODEL)
            .filter { !it.isNullOrBlank() }
            .joinToString(" ")
            .ifBlank { "phone" }

    var scanner: (() -> Unit)? = null
    var permissionAsker: ((String) -> Unit)? = null

    fun clearMessage() {
        if (state.message.isNotEmpty()) {
            state = state.copy(message = "")
        }
    }

    fun runSelfTest() = background {
        val report = phone.selfTest()
        state = state.copy(
            selfTest = report.steps,
            selfTestMs = report.elapsedMs.toLong(),
        )
    }

    fun create(title: String, onSuccess: () -> Unit = {}) {
        val clean = title.trim()
        if (clean.isEmpty()) {
            state = state.copy(message = app.getString(R.string.g_err_create_title))
            return
        }
        if (!selfTestPassed()) return
        background(onSuccess = onSuccess) {
            val answer = phone.create(clean, name, null)
            state = state.copy(
                status = answer.json,
                canReturn = false,
            )
            runCatching { readInvite(phone.invite()) }
            startValidating()
            refreshChatLocked()
            syncCodeLocked()
        }
    }

    fun say(text: String) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        val pendingId = "pending-" + System.nanoTime().toString()
        val lastHeight = state.messages.lastOrNull()?.height ?: 0L
        val optimistic = ChatLine(
            id = pendingId,
            author = state.myKey,
            who = app.getString(R.string.g_you),
            text = clean,
            caption = "",
            mime = "text/plain",
            size = clean.toByteArray().size,
            height = lastHeight,
            heldHere = true,
            verified = false,
            sending = true,
        )
        state = state.copy(
            messages = state.messages + optimistic,
            message = "",
        )
        background(
            quiet = true,
            onFailure = {
                state = state.copy(messages = state.messages.filterNot { it.id == pendingId })
            },
        ) {
            phone.send(clean, "")
            refreshChatLocked()
        }
    }

    fun sendFile(uri: android.net.Uri) = background {
        val resolver = app.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val caption = fileName(uri)
        // Enforce the Garden object ceiling while streaming rather than after
        // reading an arbitrarily large video/file into the JVM heap.
        val ceiling = objectCeiling()
        val hardCap = ceiling ?: (16 * 1024 * 1024)
        val buffer = java.io.ByteArrayOutputStream()
        var exceeded = false
        var opened = false
        resolver.openInputStream(uri)?.use { stream ->
            opened = true
            val chunk = ByteArray(8192)
            while (true) {
                val read = stream.read(chunk)
                if (read <= 0) break
                if (buffer.size() + read > hardCap) {
                    exceeded = true
                    break
                }
                buffer.write(chunk, 0, read)
            }
        }
        if (!opened) {
            state = state.copy(message = app.getString(R.string.g_file_unreadable))
            return@background
        }
        if (exceeded) {
            val reportedSize = (hardCap + 1).toLong()
            state = state.copy(
                message = app.getString(
                    R.string.g_file_too_big,
                    readableSize(reportedSize),
                    readableSize(hardCap.toLong()),
                ),
            )
            return@background
        }
        val bytes = buffer.toByteArray()
        phone.sendFile(bytes.toHex(), mime, caption)
        refreshChatLocked()
    }

    /** Bytes as a person reads them. */
    private fun readableSize(bytes: Long): String = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "${bytes / 1024} KB"
        else -> "${bytes / 1024 / 1024} MB"
    }

    private fun objectCeiling(): Int? = runCatching {
        JSONObject(state.status)
            .optJSONObject("garden")
            ?.optJSONObject("limits")
            ?.optInt("max_object_bytes", 0)
            ?.takeIf { it > 0 }
    }.getOrNull()

    private fun fileName(uri: android.net.Uri): String {
        val cursor = app.contentResolver.query(uri, null, null, null, null) ?: return "file"
        return cursor.use {
            val column = it.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (column >= 0 && it.moveToFirst()) it.getString(column) ?: "file" else "file"
        }
    }

    fun readChat() = background(quiet = true) {
        refreshChatLocked()
    }

    private suspend fun refreshChatLocked() {
        val status = runCatching { phone.status().json }.getOrNull() ?: return
        val garden = runCatching { JSONObject(status).optJSONObject("garden") }.getOrNull()
        val mine = garden?.optJSONObject("me")
        val me = mine?.optString("key").orEmpty()
        val alone = (garden?.optInt("active_validators", 0) ?: 0) <= 1
        val folk = readPeople(garden, me)
        val feed = runCatching { phone.feed(FEED_LIMIT).json }.getOrElse { "" }
        val items = runCatching {
            JSONObject(feed).optJSONArray("items") ?: JSONArray()
        }.getOrElse { JSONArray() }

        val known = (state.messages + state.posts).filterNot { it.sending }.associateBy { it.id }
        val lines = mutableListOf<ChatLine>()
        for (index in 0 until items.length()) {
            val item = items.optJSONObject(index) ?: continue
            val id = item.optString("content_id")
            val seen = known[id]
            if (seen != null) {
                lines.add(seen)
                continue
            }
            val mime = item.optString("mime")
            val kind = item.optString("kind").ifBlank { GardenLogic.KIND_MESSAGE }
            var verified = false
            var picture: androidx.compose.ui.graphics.ImageBitmap? = null
            var text: String? = null
            if (mime.startsWith("text/") || mime.startsWith("image/")) {
                runCatching {
                    val got = JSONObject(phone.fetch(id).json)
                    verified = got.optBoolean("verified")
                    if (mime.startsWith("image/")) {
                        picture = pictureFrom(got.optString("hex"))
                    } else {
                        text = got.optString("text").takeIf {
                            it.isNotEmpty() && it != "null"
                        }
                    }
                }
            }
            lines.add(
                ChatLine(
                    id = id,
                    author = item.optString("author"),
                    who = item.optString("author_name")
                        .ifBlank { app.getString(R.string.g_unnamed) },
                    text = text,
                    caption = item.optString("caption"),
                    mime = mime,
                    size = item.optInt("size", 0),
                    height = item.optLong("height", 0),
                    heldHere = item.optBoolean("held_here"),
                    verified = verified,
                    picture = picture,
                    kind = kind,
                ),
            )
        }
        // The feed answers newest first; the Room reads oldest first, the way
        // a conversation is read, and Posts keep the feed's order, the way a
        // wall is read. The two are split on what the chain filed each object
        // as, not on its mime: a photo said in the Room is a message with a
        // picture, a photo shared on the wall is a post.
        val chronological = lines.asReversed()
        val said = chronological.filter { GardenLogic.isMessageKind(it.kind) }
        // A line this phone is still sending stays on screen until the chain
        // answers with it; before this it vanished on the next refresh and came
        // back a block later, which read as the message being lost.
        val stillSending = state.messages.filter { pending ->
            pending.sending && said.none { it.author == pending.author && it.text == pending.text }
        }
        val activeCode = runCatching { phone.codeNow() }.getOrNull()
        state = state.copy(
            status = status,
            canReturn = GardenLogic.canReturnToGarden(status),
            messages = said + stillSending,
            posts = lines.filterNot { GardenLogic.isMessageKind(it.kind) },
            myKey = me,
            aloneHere = alone,
            people = folk,
            waitingForHost = mine?.optString("member") == "Waiting",
            iAmHost = mine?.optBoolean("host") == true,
            feed = feed,
            code = activeCode?.code ?: state.code.takeIf { state.codeSecondsLeft > 0 }.orEmpty(),
            codeSecondsLeft = activeCode?.secondsLeft?.toLong() ?: 0L,
        )
    }

    private fun readPeople(garden: JSONObject?, me: String): List<Person> {
        val list = garden?.optJSONArray("validators") ?: return emptyList()
        val folk = mutableListOf<Person>()
        for (index in 0 until list.length()) {
            val entry = list.optJSONObject(index) ?: continue
            val key = entry.optString("key")
            folk.add(
                Person(
                    key = key,
                    name = entry.optString("name")
                        .ifBlank { app.getString(R.string.g_unnamed) },
                    state = entry.optString("status"),
                    isMe = key == me && me.isNotEmpty(),
                ),
            )
        }
        return folk.sortedWith(
            compareByDescending<Person> { it.isMe }
                .thenByDescending { it.waiting }
                .thenBy { it.name },
        )
    }

    fun answerRequest(key: String, accept: Boolean) = background {
        phone.admit(key, accept)
        refreshChatLocked()
    }

    fun readWallet() = background(quiet = true) {
        val here = runCatching { phone.walletExists() }.getOrDefault(false)
        val address = if (here) runCatching { phone.walletAddress() }.getOrNull().orEmpty() else ""
        state = state.copy(
            walletExists = here,
            walletAddress = address,
            walletLoaded = true,
        )
    }

    fun createWallet(password: String) = background {
        val seed = phone.walletCreate(password)
        state = state.copy(
            walletExists = true,
            walletAddress = seed.address,
            mnemonic = GardenLogic.normalizeMnemonicWords(seed.mnemonic),
            walletUnlocked = true,
            walletLoaded = true,
        )
    }

    fun restoreWallet(words: String, password: String) = background {
        val normalized = GardenLogic.normalizeMnemonicWords(words).joinToString(" ")
        val address = phone.walletRestore(normalized, password)
        state = state.copy(
            walletExists = true,
            walletAddress = address,
            mnemonic = emptyList(),
            walletUnlocked = true,
            walletLoaded = true,
        )
    }

    fun unlockWallet(password: String) = background {
        val address = phone.walletOpen(password)
        state = state.copy(walletUnlocked = true, walletAddress = address)
    }

    fun lockWallet() {
        state = state.copy(walletUnlocked = false)
    }

    fun forgetMnemonic() {
        state = state.copy(mnemonic = emptyList())
    }

    fun wordCount(): Int = runCatching { phone.walletWordCount().toInt() }.getOrDefault(24)

    fun openCode() = background {
        val opened = phone.openCode()
        state = state.copy(
            code = opened.code,
            codeSecondsLeft = opened.secondsLeft.toLong(),
            record = opened.record.ifBlank { state.record },
        )
    }

    fun syncCode() = background(quiet = true) {
        syncCodeLocked()
    }

    private fun syncCodeLocked() {
        val current = runCatching { phone.codeNow() }.getOrNull()
        if (current != null) {
            state = state.copy(
                code = current.code,
                codeSecondsLeft = current.secondsLeft.toLong(),
                record = current.record.ifBlank { state.record },
            )
        } else if (state.code.isNotEmpty()) {
            // The code went away between two looks. A code that was used or
            // ran out goes quietly; a code the desk shut because somebody was
            // guessing at it is said out loud, because the host read those
            // digits to someone and should know they stopped working early.
            val guessedAt = runCatching { phone.codeWasGuessedAt() }.getOrDefault(false)
            state = state.copy(
                code = "",
                codeSecondsLeft = 0L,
                message = if (guessedAt) app.getString(R.string.g_code_guessed_at) else state.message,
            )
        }
    }

    /** Tick down the visible code counter locally between core syncs. */
    fun tickCode() {
        val remaining = state.codeSecondsLeft
        if (remaining > 1L) {
            state = state.copy(codeSecondsLeft = remaining - 1L)
        } else if (remaining == 1L) {
            state = state.copy(code = "", codeSecondsLeft = 0L)
        }
    }

    fun joinWithCode(code: String, onSuccess: () -> Unit = {}) {
        if (!selfTestPassed()) return
        background(onSuccess = onSuccess) {
            val answer = phone.joinWithCode(code.trim(), name)
            state = state.copy(
                status = answer.json,
                preview = "",
                previewRecord = "",
                canReturn = false,
            )
            runCatching { readInvite(phone.invite()) }
            startValidating()
            refreshChatLocked()
        }
    }

    fun fetch(contentId: String) = background {
        if (contentId.isBlank()) return@background
        state = state.copy(fetched = phone.fetch(contentId.trim()).json)
    }

    fun refreshInvite() = background(quiet = true) {
        runCatching { readInvite(phone.invite()) }
    }

    /** Handle an incoming invite deep-link and signal the navigator to open Join. */
    fun receiveInviteLink(link: String) {
        val clean = GardenLogic.extractClipboardInvite(link) ?: return
        state = state.copy(pendingJoinLink = clean)
        preview(clean)
    }

    fun consumePendingJoinLink() {
        if (state.pendingJoinLink.isNotEmpty()) {
            state = state.copy(pendingJoinLink = "")
        }
    }

    /**
     * Section 5.9: inspect clipboard strictly for a Garden invite prefix.
     * Any other clipboard content is ignored and never stored.
     */
    fun checkClipboardInvite(rawClipboard: String?) {
        val invite = GardenLogic.extractClipboardInvite(rawClipboard) ?: return
        if (invite == state.dismissedClipboardInvite || invite == state.record) return
        if (state.seated) return
        state = state.copy(clipboardInvite = invite)
    }

    fun dismissClipboardInvite() {
        state = state.copy(
            dismissedClipboardInvite = state.clipboardInvite,
            clipboardInvite = "",
        )
    }

    /** Preview who is inviting and when the record expires before joining. */
    /** Monotonic ticket of the newest preview request; older reads are dropped. */
    private var previewTicket = 0L

    fun preview(record: String) {
        val trimmed = record.trim()
        // Every change of the input clears the earlier answer and takes a new
        // ticket; a slower read that comes back after a newer one is dropped,
        // so a stale card can never stand behind the Join button.
        previewTicket += 1
        val ticket = previewTicket
        state = state.copy(preview = "", previewRecord = "")
        if (trimmed.isEmpty()) {
            return
        }
        scope.launch {
            val shown = withContext(Dispatchers.IO) {
                runCatching {
                    val json = JSONObject(phone.readRecord(trimmed).json)
                    val owner = json.optString("owner").take(16)
                    val until = stamp(json.optLong("expires_at_ms"))
                    // The card names the host and says how full the Garden
                    // is, when the record carries them: a person agreeing to
                    // join should know whose network it is and whether there
                    // is a seat left, before the tap and not after.
                    val lines = mutableListOf(app.getString(R.string.g_preview_invited, owner, until))
                    val host = json.optString("host").take(16)
                    if (host.isNotEmpty() && host != owner) {
                        lines.add(app.getString(R.string.g_preview_host, host))
                    }
                    val seatsTotal = json.optInt("peers_total", 0)
                    if (seatsTotal > 0) {
                        val taken = json.optJSONArray("peers")?.length() ?: json.optInt("peers", 0)
                        lines.add(app.getString(R.string.g_preview_seats, taken, seatsTotal))
                    }
                    lines.joinToString("\n")
                }.getOrElse { "" }
            }
            if (ticket != previewTicket) return@launch
            state = state.copy(
                preview = shown,
                previewRecord = if (shown.isEmpty()) "" else trimmed,
                message = if (shown.isEmpty()) app.getString(R.string.g_preview_invalid) else "",
            )
        }
    }

    fun join(record: String, onSuccess: () -> Unit = {}) {
        if (!selfTestPassed()) return
        previewTicket += 1
        background(onSuccess = onSuccess) {
            val answer = phone.join(record.trim(), name)
            state = state.copy(
                status = answer.json,
                preview = "",
                previewRecord = "",
                clipboardInvite = "",
                canReturn = false,
            )
            runCatching { readInvite(phone.invite()) }
            startValidating()
            refreshChatLocked()
        }
    }

    fun refreshStatus() = background(quiet = true) {
        val status = phone.status().json
        state = state.copy(
            status = status,
            canReturn = GardenLogic.canReturnToGarden(status),
        )
    }

    fun returnToGarden(onSuccess: () -> Unit = {}) = background(onSuccess = onSuccess) {
        val answer = phone.rejoin()
        state = state.copy(
            status = answer.json,
            preview = "",
            canReturn = false,
        )
        runCatching { readInvite(phone.invite()) }
        startValidating()
        refreshChatLocked()
    }

    fun leave() = background {
        val answer = phone.leave()
        val canReturn = GardenLogic.canReturnToGarden(answer.json)
        if (!canReturn) {
            GardenValidatorService.stop(app)
        }
        // Preserve wallet, readiness and self-test state across stepping out or retiring.
        state = state.copy(
            status = answer.json,
            record = "",
            preview = "",
            previewRecord = "",
            feed = "",
            fetched = "",
            messages = emptyList(),
            myKey = "",
            aloneHere = true,
            people = emptyList(),
            waitingForHost = false,
            iAmHost = false,
            code = "",
            codeSecondsLeft = 0L,
            canReturn = canReturn,
            message = "",
        )
    }

    fun resumeIfSeated() = background(quiet = true) {
        if (!GardenHolder.hasGarden(app)) {
            state = state.copy(resumeChecked = true)
            return@background
        }
        startValidating()
        val status = runCatching { phone.status().json }.getOrDefault("")
        state = state.copy(
            status = status,
            canReturn = GardenLogic.canReturnToGarden(status),
            resumeChecked = true,
        )
        runCatching { readInvite(phone.invite()) }
        refreshChatLocked()
        if (!GardenLogic.hasGardenSeat(state.status)) {
            state = state.copy(message = app.getString(R.string.g_network_ended))
        }
    }

    fun scan() {
        (scanner ?: return).invoke()
    }

    fun askForNotifications() {
        val permission = GardenReadiness.notificationPermission()
        if (permission == null) {
            readPermissions()
            return
        }
        permissionAsker?.invoke(permission)
    }

    fun readPermissions() {
        state = state.copy(readiness = GardenReadiness.read(app))
    }

    private fun startValidating() {
        val failure = runCatching { GardenValidatorService.start(app) }.exceptionOrNull()
            ?: return
        state = state.copy(
            message = app.getString(R.string.g_background_refused) +
                " " + (failure.message ?: failure.toString()),
        )
    }

    /**
     * Fail-closed QR confirmation: preview the scanned invite in Join so the
     * owner sees host and expiry and explicitly confirms with one tap.
     */
    fun scanned(record: String) {
        receiveInviteLink(record)
    }

    private fun selfTestPassed(): Boolean {
        val passed = state.selfTest.isNotEmpty() && state.selfTest.all { it.passed }
        if (!passed) {
            state = state.copy(message = app.getString(R.string.g_self_test_first))
        }
        return passed
    }

    private fun readInvite(answer: GardenAnswer) {
        val json = runCatching { JSONObject(answer.json) }.getOrNull() ?: return
        val record = json.optString("record").ifBlank { json.optString("invite") }
        if (record.isNotEmpty()) {
            state = state.copy(record = record)
        }
    }

    private fun stamp(millis: Long): String {
        if (millis <= 0L) return ""
        return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(millis))
    }

    private fun background(
        quiet: Boolean = false,
        onSuccess: (() -> Unit)? = null,
        onFailure: (() -> Unit)? = null,
        work: suspend () -> Unit,
    ) {
        scope.launch {
            if (!quiet) {
                state = state.copy(busy = true, message = "")
            }
            val err = withContext(Dispatchers.IO) {
                runCatching { work() }.exceptionOrNull()
            }
            if (err != null) {
                onFailure?.invoke()
                state = state.copy(
                    busy = false,
                    message = err.message ?: err.toString(),
                )
            } else {
                if (!quiet) {
                    state = state.copy(busy = false)
                }
                onSuccess?.invoke()
            }
        }
    }

    private fun ByteArray.toHex(): String = buildString(size * 2) {
        for (byte in this@toHex) {
            val v = byte.toInt() and 0xFF
            append(HEX[v ushr 4])
            append(HEX[v and 0x0F])
        }
    }

    companion object {
        private const val UI_PREFS = "budlum_garden_ui"
        private const val PREF_SKIN = "skin"
        private const val FEED_LIMIT = 100u
        private val HEX = "0123456789abcdef".toCharArray()
    }
}
