package network.budlum.validator.garden

import android.graphics.BitmapFactory
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import network.budlum.validator.R

/**
 * The Garden conversation room, ordered strictly by chain block and transaction
 * position. Tapping any message opens its verified chain provenance and B.U.D.
 * 3.0 custody details (section 3.9).
 */
@Composable
fun ChatScreen(model: GardenModel) {
    val state = model.state
    val skin = model.skin
    var draft by remember { mutableStateOf("") }
    var inspected by remember { mutableStateOf<ChatLine?>(null) }
    var fullImage by remember { mutableStateOf<ImageBitmap?>(null) }
    var stickersOpen by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()

    LaunchedEffect(Unit) {
        while (true) {
            model.readChat()
            delay(REFRESH_MS)
        }
    }
    // The design file breaks a conversation with the day it happened; the
    // chain's day is the block, so the number of the block a line landed in
    // is drawn once, above the first line of that block. A line still on its
    // way has no block yet and opens none.
    val rows = remember(state.messages) {
        buildList {
            var previous: Long? = null
            for (line in state.messages) {
                if (!line.sending && GardenLogic.startsNewBlock(previous, line.height)) {
                    add(RoomRow.Block(line.height))
                    previous = line.height
                }
                add(RoomRow.Line(line))
            }
        }
    }
    LaunchedEffect(rows.size) {
        if (rows.isNotEmpty()) {
            listState.animateScrollToItem(rows.size - 1)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .navigationBarsPadding()
            .imePadding(),
    ) {
        Box(modifier = Modifier.weight(1f)) {
            if (state.messages.isEmpty()) {
                // The file opens an empty talk with three stickers and the
                // line "start the talk with a sticker": one tap says the
                // first thing, and the thing it says is a sentence a person
                // would say, carried on the chain as any other message.
                Column(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    GardenBrandMark(skin = skin, height = 20.dp, onSurface = false)
                    Label(
                        text = stringResource(R.string.g_nothing_said),
                        skin = skin,
                        color = skin.muted,
                    )
                    Label(
                        text = stringResource(R.string.g_sticker_start),
                        skin = skin,
                        color = skin.ink,
                    )
                    StickerRow(skin = skin, enabled = !state.busy, onPick = { model.say(it) })
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(
                        rows,
                        key = { row ->
                            when (row) {
                                is RoomRow.Block -> "block:" + row.height
                                is RoomRow.Line -> row.line.id
                            }
                        },
                    ) { row ->
                        when (row) {
                            is RoomRow.Block -> BlockDivider(height = row.height, skin = skin)
                            is RoomRow.Line -> Bubble(
                                line = row.line,
                                mine = row.line.author == state.myKey && state.myKey.isNotEmpty(),
                                skin = skin,
                                onInspect = { inspected = row.line },
                                onOpenImage = { bmp -> fullImage = bmp },
                            )
                        }
                    }
                }
            }
        }
        if (state.message.isNotEmpty()) {
            Label(
                text = state.message,
                skin = skin,
                color = skin.danger,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 4.dp),
            )
        }
        Rule(skin = skin, color = skin.rule)
        if (stickersOpen && state.messages.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(skin.surface.copy(alpha = 0.96f))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.Center,
            ) {
                StickerRow(
                    skin = skin,
                    enabled = !state.busy,
                    onPick = {
                        stickersOpen = false
                        model.say(it)
                    },
                )
            }
        }
        Composer(
            draft = draft,
            busy = state.busy,
            skin = skin,
            stickersOpen = stickersOpen,
            onDraft = { draft = it },
            onSend = {
                val trimmed = draft.trim()
                if (trimmed.isNotEmpty()) {
                    model.say(trimmed)
                    draft = ""
                }
            },
            onStickers = { stickersOpen = !stickersOpen },
        )
    }

    inspected?.let { line ->
        MessageProofDialog(
            line = line,
            skin = skin,
            onDismiss = { inspected = null },
        )
    }

    fullImage?.let { bmp ->
        FullScreenImageDialog(
            image = bmp,
            skin = skin,
            onDismiss = { fullImage = null },
        )
    }
}

/**
 * One message bubble using the chat section's measured radii (32 px = 10.7 dp)
 * and surface fill on both sides, with sage/accent metadata and proof cues.
 */
@Composable
private fun Bubble(
    line: ChatLine,
    mine: Boolean,
    skin: Skin,
    onInspect: () -> Unit,
    onOpenImage: (ImageBitmap) -> Unit,
) {
    val bg = if (skin.isDark) skin.surface else Chalk
    val border = if (mine) skin.accentOnSurface else skin.surfaceRule
    val textColor = skin.surfaceInk
    val metaColor = skin.accentOnSurface

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(if (line.sending) 0.72f else 1f),
        horizontalArrangement = if (mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 296.dp)
                .background(bg, RoundedCornerShape(BUBBLE_RADIUS))
                .border(1.dp, border, RoundedCornerShape(BUBBLE_RADIUS))
                .heightIn(min = 48.dp)
                .clickable(onClick = onInspect)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            if (!mine) {
                Text(
                    text = line.who,
                    style = MaterialTheme.typography.titleSmall,
                    color = textColor,
                )
            }
            if (line.picture != null) {
                Image(
                    bitmap = line.picture,
                    contentDescription = line.caption,
                    contentScale = ContentScale.FillWidth,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 240.dp)
                        .heightIn(min = 48.dp)
                        .clickable { onOpenImage(line.picture) },
                )
                if (line.caption.isNotBlank()) {
                    Text(
                        text = line.caption,
                        style = MaterialTheme.typography.bodySmall,
                        color = textColor,
                    )
                }
            } else if (line.isFile) {
                Text(
                    text = line.caption.ifBlank { stringResource(R.string.g_a_file) },
                    style = MaterialTheme.typography.bodyMedium,
                    color = textColor,
                )
            } else {
                Text(
                    text = line.text.orEmpty(),
                    style = MaterialTheme.typography.bodyMedium,
                    color = textColor,
                )
            }
            Label(footer(line), skin = skin, color = metaColor)
        }
    }
}

@Composable
private fun footer(line: ChatLine): String {
    if (line.sending) return stringResource(R.string.g_sending)
    val parts = mutableListOf(stringResource(R.string.g_block, line.height.toInt()))
    if (line.heldHere) parts.add(stringResource(R.string.g_kept_here))
    if (line.verified) parts.add(stringResource(R.string.g_checked))
    return parts.joinToString(" · ")
}

/** One row of the Room: a line somebody said, or the block divider above it. */
private sealed interface RoomRow {
    data class Block(val height: Long) : RoomRow
    data class Line(val line: ChatLine) : RoomRow
}

/**
 * The block's number between two runs of lines, drawn the way the design
 * file draws a date: a small label in the middle, a hairline either side.
 */
@Composable
private fun BlockDivider(height: Long, skin: Skin) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(modifier = Modifier.weight(1f).height(1.dp).background(skin.rule))
        Label(
            text = stringResource(R.string.g_block, height.toInt()),
            skin = skin,
            color = skin.muted,
        )
        Box(modifier = Modifier.weight(1f).height(1.dp).background(skin.rule))
    }
}

/** The three stickers of the design file, each one a sentence when tapped. */
private enum class Sticker(val face: Int) {
    Hello(R.string.g_sticker_hello),
    Back(R.string.g_sticker_back),
    Who(R.string.g_sticker_who),
}

/**
 * Three cube stickers side by side.
 *
 * The file draws them as small cubes with a face each: one glad, one sorry,
 * one looking. The cube is the floor's own tile, the colour is the skin's
 * accent, because the file's sticker yellow was not measured and a colour
 * that is not measured is not used. Tapping one says its sentence.
 */
@Composable
private fun StickerRow(skin: Skin, enabled: Boolean, onPick: (String) -> Unit) {
    val haptic = LocalHapticFeedback.current
    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Sticker.entries.forEach { sticker ->
            val says = stringResource(sticker.face)
            Box(
                modifier = Modifier
                    .size(64.dp)
                    .clickable(enabled = enabled, role = Role.Button) {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onPick(says)
                    }
                    .semantics { contentDescription = says },
                contentAlignment = Alignment.Center,
            ) {
                StickerCube(sticker = sticker, skin = skin)
            }
        }
    }
}

@Composable
private fun StickerCube(sticker: Sticker, skin: Skin) {
    val body = skin.accentOnSurface
    val ink = if (skin.isDark) Ink else Chalk
    Canvas(modifier = Modifier.size(52.dp)) {
        val w = size.width
        val h = size.height
        val top = Path().apply {
            moveTo(w * 0.50f, h * 0.06f)
            lineTo(w * 0.92f, h * 0.28f)
            lineTo(w * 0.50f, h * 0.50f)
            lineTo(w * 0.08f, h * 0.28f)
            close()
        }
        val left = Path().apply {
            moveTo(w * 0.08f, h * 0.28f)
            lineTo(w * 0.50f, h * 0.50f)
            lineTo(w * 0.50f, h * 0.94f)
            lineTo(w * 0.08f, h * 0.72f)
            close()
        }
        val right = Path().apply {
            moveTo(w * 0.92f, h * 0.28f)
            lineTo(w * 0.50f, h * 0.50f)
            lineTo(w * 0.50f, h * 0.94f)
            lineTo(w * 0.92f, h * 0.72f)
            close()
        }
        drawPath(top, body.copy(alpha = 0.55f))
        drawPath(left, body)
        drawPath(right, body.copy(alpha = 0.8f))
        // The face sits on the left side, the way the file turns its cubes.
        val eye = w * 0.035f
        val stroke = Stroke(width = w * 0.045f, cap = StrokeCap.Round)
        when (sticker) {
            Sticker.Hello -> {
                drawCircle(ink, eye, Offset(w * 0.20f, h * 0.50f))
                drawCircle(ink, eye, Offset(w * 0.38f, h * 0.59f))
                drawArc(
                    color = ink,
                    startAngle = 20f,
                    sweepAngle = 110f,
                    useCenter = false,
                    topLeft = Offset(w * 0.17f, h * 0.52f),
                    size = Size(w * 0.24f, h * 0.22f),
                    style = stroke,
                )
            }
            Sticker.Back -> {
                drawCircle(ink, eye, Offset(w * 0.20f, h * 0.50f))
                drawCircle(ink, eye, Offset(w * 0.38f, h * 0.59f))
                drawArc(
                    color = ink,
                    startAngle = 200f,
                    sweepAngle = 110f,
                    useCenter = false,
                    topLeft = Offset(w * 0.17f, h * 0.66f),
                    size = Size(w * 0.24f, h * 0.20f),
                    style = stroke,
                )
                // One tear, as the file draws it.
                drawCircle(ink, eye * 1.2f, Offset(w * 0.40f, h * 0.70f))
            }
            Sticker.Who -> {
                drawCircle(ink, eye, Offset(w * 0.19f, h * 0.49f))
                // A magnifying glass over the other eye: looking for somebody.
                drawCircle(ink, w * 0.085f, Offset(w * 0.37f, h * 0.60f), style = stroke)
                drawLine(
                    ink,
                    Offset(w * 0.43f, h * 0.67f),
                    Offset(w * 0.48f, h * 0.76f),
                    strokeWidth = w * 0.05f,
                    cap = StrokeCap.Round,
                )
            }
        }
    }
}

/** Section 3.9: verify block height, content id, author key and B.U.D. 3.0 custody. */
@Composable
internal fun MessageProofDialog(
    line: ChatLine,
    skin: Skin,
    onDismiss: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val haptic = LocalHapticFeedback.current
    var copiedLabel by remember { mutableStateOf(false) }

    Dialog(onDismissRequest = onDismiss) {
        Sheet(skin = skin) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.g_chain_proof),
                        style = MaterialTheme.typography.titleSmall,
                        color = skin.surfaceInk,
                    )
                    Label(
                        text = stringResource(R.string.g_close),
                        skin = skin,
                        color = skin.accentOnSurface,
                        modifier = Modifier.heightIn(min = 48.dp).clickable(onClick = onDismiss),
                    )
                }
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_block, line.height.toInt()),
                    value = line.who,
                    skin = skin,
                )
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_content_id),
                    value = GardenLogic.shortAddress(line.id),
                    skin = skin,
                )
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_author_key),
                    value = GardenLogic.shortAddress(line.author),
                    skin = skin,
                )
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_size_label),
                    value = GardenLogic.formatBytes(line.size.toLong()),
                    skin = skin,
                )
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_held_label),
                    value = if (line.heldHere) {
                        stringResource(R.string.g_yes)
                    } else {
                        stringResource(R.string.g_no)
                    },
                    skin = skin,
                    valueColor = if (line.heldHere) skin.accentOnSurface else skin.surfaceMuted,
                )
                Rule(skin = skin)
                Fact(
                    name = stringResource(R.string.g_verified_label),
                    value = if (line.verified) {
                        stringResource(R.string.g_yes)
                    } else {
                        stringResource(R.string.g_no)
                    },
                    skin = skin,
                    valueColor = if (line.verified) skin.accentOnSurface else skin.surfaceMuted,
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (!line.text.isNullOrBlank()) {
                        RuleButton(
                            text = if (copiedLabel) {
                                stringResource(R.string.g_copied)
                            } else {
                                stringResource(R.string.g_copy_text)
                            },
                            onTap = {
                                clipboard.setText(AnnotatedString(line.text))
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                copiedLabel = true
                            },
                            skin = skin,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    RuleButton(
                        text = stringResource(R.string.g_content_id),
                        onTap = {
                            clipboard.setText(AnnotatedString(line.id))
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            copiedLabel = true
                        },
                        skin = skin,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

@Composable
internal fun FullScreenImageDialog(
    image: ImageBitmap,
    skin: Skin,
    onDismiss: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Ground.copy(alpha = 0.94f))
                .heightIn(min = 48.dp)
                .clickable(onClick = onDismiss)
                .padding(16.dp),
        ) {
            Image(
                bitmap = image,
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .align(Alignment.Center),
            )
            RuleButton(
                text = stringResource(R.string.g_close),
                onTap = onDismiss,
                skin = Skin.Ground,
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(top = 24.dp),
            )
        }
    }
}

/**
 * The composer of the design file: a sparkle on the left, the words in the
 * middle, the arrow on the right. The sparkle opens the stickers; a file is
 * shared from the wall, not said in the Room, so the paperclip lives there.
 */
@Composable
private fun Composer(
    draft: String,
    busy: Boolean,
    skin: Skin,
    stickersOpen: Boolean,
    onDraft: (String) -> Unit,
    onSend: () -> Unit,
    onStickers: () -> Unit,
) {
    val iconTint = if (skin.isDark) Page else Ink
    val haptic = LocalHapticFeedback.current
    val stickersLabel = stringResource(R.string.g_stickers)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(skin.surface.copy(alpha = 0.96f))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .size(48.dp)
                .clickable(role = Role.Button) {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onStickers()
                }
                .semantics { contentDescription = stickersLabel },
            contentAlignment = Alignment.Center,
        ) {
            SparkleIcon(tint = if (stickersOpen) skin.accentOnSurface else iconTint)
        }
        OutlinedTextField(
            value = draft,
            onValueChange = onDraft,
            placeholder = { Label(stringResource(R.string.g_say), skin = skin) },
            modifier = Modifier.weight(1f),
            maxLines = 4,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(
                onSend = {
                    if (draft.isNotBlank() && !busy) onSend()
                },
            ),
            colors = gardenTextFieldColors(skin),
            shape = RoundedCornerShape(CHAT_CONTROL_RADIUS),
        )
        Glyph(
            which = R.drawable.icon_send,
            description = stringResource(R.string.g_send),
            onTap = onSend,
            size = 24.dp,
            enabled = draft.isNotBlank() && !busy,
            tint = if (draft.isNotBlank() && !busy) skin.accentOnSurface else iconTint,
        )
    }
}

/** The four-point sparkle the design file puts at the head of its composer. */
@Composable
internal fun SparkleIcon(tint: Color, modifier: Modifier = Modifier, size: Dp = 22.dp) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val path = Path().apply {
            moveTo(w * 0.5f, h * 0.06f)
            cubicTo(w * 0.56f, h * 0.34f, w * 0.66f, h * 0.44f, w * 0.94f, h * 0.5f)
            cubicTo(w * 0.66f, h * 0.56f, w * 0.56f, h * 0.66f, w * 0.5f, h * 0.94f)
            cubicTo(w * 0.44f, h * 0.66f, w * 0.34f, h * 0.56f, w * 0.06f, h * 0.5f)
            cubicTo(w * 0.34f, h * 0.44f, w * 0.44f, h * 0.34f, w * 0.5f, h * 0.06f)
            close()
        }
        drawPath(path, tint, style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round))
    }
}

/** Chat bubble corner measured from the 1080 px Figma chat sheet (32 px = 10.7 dp). */
internal val BUBBLE_RADIUS = 10.7.dp

/** Chat control corner measured from the same sheet (16 px = 5.3 dp). */
internal val CHAT_CONTROL_RADIUS = 5.3.dp

private const val REFRESH_MS = 3000L

private const val MAX_DECODED_IMAGE_SIDE = 2048
private const val MAX_DECLARED_IMAGE_SIDE = 32768

/** Decode verified image bytes with bounds sampling so a compressed bomb cannot exhaust heap or canvas memory. */
internal fun pictureFrom(hex: String): ImageBitmap? {
    if (hex.length < 2 || hex.length % 2 != 0) return null
    val bytes = ByteArray(hex.length / 2)
    for (i in bytes.indices) {
        val hi = hex[i * 2].digitToIntOrNull(16) ?: return null
        val lo = hex[i * 2 + 1].digitToIntOrNull(16) ?: return null
        bytes[i] = ((hi shl 4) or lo).toByte()
    }
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
    val width = bounds.outWidth
    val height = bounds.outHeight
    if (width <= 0 || height <= 0 || width > MAX_DECLARED_IMAGE_SIDE || height > MAX_DECLARED_IMAGE_SIDE) {
        return null
    }
    var sample = 1
    while (width / sample > MAX_DECODED_IMAGE_SIDE || height / sample > MAX_DECODED_IMAGE_SIDE) {
        sample *= 2
    }
    val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
    return runCatching {
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)?.asImageBitmap()
    }.getOrNull()
}
