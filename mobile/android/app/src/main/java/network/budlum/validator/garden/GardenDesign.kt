package network.budlum.validator.garden

import android.graphics.Bitmap
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldColors
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.imageResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.EnumMap
import network.budlum.validator.R

/**
 * The pieces every Garden screen is built from.
 *
 * The tile is the 60 pixel cube the design file specifies (sheet 42:750);
 * the icons are the exported Figma assets and geometric hairlines; the three
 * skins advance surface, ink and accent layers together so text and controls
 * never collide on any background.
 */

/** The three skins offered by the top-right Figma skin switch. */
enum class Skin(
    val behind: Color,
    val surface: Color,
    val ink: Color,
    val surfaceInk: Color,
    val muted: Color,
    val surfaceMuted: Color,
    val rule: Color,
    val surfaceRule: Color,
    val accent: Color,
    val accentOnSurface: Color,
    val danger: Color,
    val isDark: Boolean,
) {
    Page(
        behind = Color(0xFFFBFCFA),
        surface = Color(0xFFFFFFFF),
        ink = Color(0xFF060705),
        surfaceInk = Color(0xFF060705),
        muted = Color(0xFF333333),
        surfaceMuted = Color(0xFF333333),
        rule = Color(0xFFE6E6E6),
        surfaceRule = Color(0xFFE6E6E6),
        accent = Color(0xFF060705),
        accentOnSurface = Color(0xFF060705),
        danger = Color(0xFF8C0000),
        isDark = false,
    ),
    Sage(
        behind = Color(0xFF98AE89),
        surface = Color(0xFFFBFCFA),
        ink = Color(0xFF060705),
        surfaceInk = Color(0xFF060705),
        muted = Color(0xFF333333),
        surfaceMuted = Color(0xFF333333),
        rule = Color(0xFF899D7C),
        surfaceRule = Color(0xFFE6E6E6),
        accent = Color(0xFF060705),
        accentOnSurface = Color(0xFF060705),
        danger = Color(0xFF060705),
        isDark = false,
    ),
    Ground(
        behind = Color(0xFF060705),
        surface = Color(0xFF191919),
        ink = Color(0xFFFBFCFA),
        surfaceInk = Color(0xFFFBFCFA),
        muted = Color(0xFFBDBDBD),
        surfaceMuted = Color(0xFFBDBDBD),
        rule = Color(0xFF333333),
        surfaceRule = Color(0xFF333333),
        accent = Color(0xFF98AE89),
        accentOnSurface = Color(0xFF98AE89),
        danger = Color(0xFFFBFCFA),
        isDark = true,
    );

    companion object {
        fun fromName(name: String?): Skin =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: Page
    }
}

/**
 * The design's tile, and so its unit of space.
 *
 * The tile is 60 px in the file and was laid down here at 60 dp. A phone
 * runs at three times density, so the 60 px cell is 20 dp and the sheet
 * is 1080 px across to the phone's 360. At 60 dp the floor came out as a
 * handful of enormous squares where the file draws a fine mesh.
 */
val TILE = 20.dp

/** The cube tile, repeated across the viewport with smooth skin transitions. */
@Composable
fun CubeFloor(theme: Skin, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val tile = ImageBitmap.imageResource(
        when (theme) {
            Skin.Page -> R.drawable.tile_page
            Skin.Sage -> R.drawable.tile_sage
            Skin.Ground -> R.drawable.tile_ground
        },
    )
    val animatedBg by animateColorAsState(
        targetValue = theme.behind,
        animationSpec = tween(GardenMotion.BASE_MS, easing = GardenMotion.Ease),
        label = "floorBg",
    )
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(animatedBg)
            .drawBehind { tileAcross(tile) },
    ) {
        content()
    }
}

/** Lay the tile edge to edge at its own size, the way the sheet does. */
private fun DrawScope.tileAcross(tile: ImageBitmap) {
    val step = TILE.toPx()
    if (step <= 0f) return
    var y = 0f
    while (y < size.height) {
        var x = 0f
        while (x < size.width) {
            drawImage(
                image = tile,
                dstOffset = androidx.compose.ui.unit.IntOffset(x.toInt(), y.toInt()),
                dstSize = androidx.compose.ui.unit.IntSize(step.toInt(), step.toInt()),
                alpha = 0.52f,
            )
            x += step
        }
        y += step
    }
}

/** A flat architectural panel with crisp 1dp hairline and full skin awareness. */
@Composable
fun Slab(
    modifier: Modifier = Modifier,
    skin: Skin = Skin.Page,
    fill: Color = skin.surface,
    rule: Color = skin.surfaceRule,
    content: @Composable () -> Unit,
) {
    Box(
        modifier = modifier
            .background(fill, RectangleShape)
            .border(1.dp, rule, RectangleShape),
    ) {
        content()
    }
}

/**
 * The small tracked label the sheets use everywhere: field names, tab titles,
 * metadata and helper cues.
 */
@Composable
fun Label(
    text: String,
    modifier: Modifier = Modifier,
    skin: Skin = Skin.Page,
    color: Color = skin.surfaceMuted,
) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelSmall,
        color = color,
        modifier = modifier,
    )
}

/** One of the exported Figma PNG glyphs, tinted gently for contrast when needed. */
@Composable
fun Glyph(
    which: Int,
    description: String,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    enabled: Boolean = true,
    tint: Color? = null,
) {
    val haptic = LocalHapticFeedback.current
    Box(
        modifier = modifier
            .size(size + 14.dp)
            .heightIn(min = 48.dp)
            .clickable(enabled = enabled, role = Role.Button) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onTap()
            }
            .alpha(if (enabled) 1f else 0.35f),
        contentAlignment = Alignment.Center,
    ) {
        Image(
            painter = painterResource(which),
            contentDescription = description,
            colorFilter = tint?.let { ColorFilter.tint(it) },
            modifier = Modifier.size(size),
        )
    }
}

/**
 * A hairline-framed architectural action button.
 *
 * Respects the active skin so buttons stay legible on Page, Sage and Ground alike.
 */
@Composable
fun RuleButton(
    text: String,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    skin: Skin = Skin.Page,
    onSurface: Boolean = true,
    rule: Color? = null,
    ink: Color? = null,
    filled: Boolean = false,
) {
    val haptic = LocalHapticFeedback.current
    val resolvedAccent = if (onSurface) skin.accentOnSurface else skin.accent
    val activeRule = rule ?: resolvedAccent
    val activeInk = if (filled) {
        if (activeRule == Ink || activeRule == SageDeep || activeRule == Flow) Chalk else Ink
    } else {
        ink ?: resolvedAccent
    }
    val disabledColor = if (skin.isDark) Color(0xFF333333) else Color(0xFFBDBDBD)
    val bg = when {
        !filled -> Color.Transparent
        enabled -> activeRule
        else -> disabledColor.copy(alpha = 0.25f)
    }
    Box(
        modifier = modifier
            .background(bg, RoundedCornerShape(CONTROL_RADIUS))
            .border(
                width = 1.dp,
                color = if (enabled) activeRule else disabledColor,
                shape = RoundedCornerShape(CONTROL_RADIUS),
            )
            .heightIn(min = 48.dp)
            .clickable(enabled = enabled, role = Role.Button) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onTap()
            }
            .padding(horizontal = 14.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text.lowercase(),
            style = MaterialTheme.typography.labelSmall,
            color = if (enabled) activeInk else disabledColor,
        )
    }
}

/** A label and its value on one line, contrast-safe across all three skins. */
@Composable
fun Fact(
    name: String,
    value: String,
    modifier: Modifier = Modifier,
    skin: Skin = Skin.Page,
    valueColor: Color = skin.surfaceInk,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 9.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Label(name, skin = skin)
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = valueColor,
        )
    }
}

/** A 1dp hairline across the width, the design's separator. */
@Composable
fun Rule(skin: Skin = Skin.Page, color: Color = skin.surfaceRule) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(color),
    )
}

/** Contrast-safe Material3 text field colours matched to the active Budlum skin. */
@Composable
fun gardenTextFieldColors(skin: Skin): TextFieldColors =
    OutlinedTextFieldDefaults.colors(
        focusedTextColor = skin.surfaceInk,
        unfocusedTextColor = skin.surfaceInk,
        disabledTextColor = skin.surfaceMuted,
        cursorColor = skin.accentOnSurface,
        focusedBorderColor = skin.accentOnSurface,
        unfocusedBorderColor = skin.surfaceRule,
        focusedPlaceholderColor = skin.surfaceMuted,
        unfocusedPlaceholderColor = skin.surfaceMuted,
        focusedContainerColor = if (skin.isDark) Color(0xFF191919) else Color(0xFFFFFFFF),
        unfocusedContainerColor = if (skin.isDark) Color(0xFF191919) else Color(0xFFFFFFFF),
    )

/**
 * The three-square Figma skin switch (`Page`, `Sage`, `Ground`), interactive
 * from every screen so the person can flip the floor at any moment.
 */
@Composable
fun SkinSwitch(
    current: Skin,
    onSelect: (Skin) -> Unit,
    modifier: Modifier = Modifier,
) {
    val haptic = LocalHapticFeedback.current
    val labels = mapOf(
        Skin.Page to stringResource(R.string.g_skin_page),
        Skin.Sage to stringResource(R.string.g_skin_sage),
        Skin.Ground to stringResource(R.string.g_skin_ground),
    )
    Row(
        modifier = modifier
            .border(1.dp, current.rule, RoundedCornerShape(3.dp))
            .background(current.surface.copy(alpha = 0.85f), RoundedCornerShape(3.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Skin.entries.forEach { option ->
            val selected = current == option
            val desc = labels[option] ?: option.name
            val borderColor = when {
                selected && current.isDark -> Page
                selected -> Ink
                option == Skin.Ground -> Color(0xFF333333)
                else -> Color(0xFFBDBDBD)
            }
            Box(
                modifier = Modifier
                    .size(18.dp)
                    .background(option.behind, RoundedCornerShape(2.dp))
                    .border(if (selected) 1.5.dp else 1.dp, borderColor, RoundedCornerShape(2.dp))
                    .semantics { contentDescription = desc }
                    .heightIn(min = 48.dp)
                    .clickable(role = Role.RadioButton) {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelect(option)
                    },
            )
        }
    }
}

/** The Budlum Garden sparkle-key brand emblem derived from the official logo. */
@Composable
fun GardenBrandMark(
    skin: Skin,
    modifier: Modifier = Modifier,
    height: Dp = 18.dp,
    onSurface: Boolean = false,
) {
    val tint = when {
        skin == Skin.Sage && !onSurface -> Ink
        skin == Skin.Ground -> Sage
        else -> null
    }
    Image(
        painter = painterResource(R.drawable.ic_budlum_garden_mark),
        contentDescription = stringResource(R.string.app_name),
        colorFilter = tint?.let { ColorFilter.tint(it) },
        modifier = modifier.height(height),
    )
}

/** Crisp geometric back chevron drawn at Figma hairline weight. */
@Composable
fun BackChevronIcon(tint: Color, modifier: Modifier = Modifier, size: Dp = 14.dp) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        val path = Path().apply {
            moveTo(w * 0.66f, h * 0.16f)
            lineTo(w * 0.30f, h * 0.50f)
            lineTo(w * 0.66f, h * 0.84f)
        }
        drawPath(path, color = tint, style = stroke)
    }
}

/** Crisp geometric eye icon for password reveal/hide (matches Figma eye control). */
@Composable
fun EyeIcon(visible: Boolean, tint: Color, modifier: Modifier = Modifier, size: Dp = 18.dp) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = Stroke(width = 1.4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        val arch = Path().apply {
            moveTo(w * 0.08f, h * 0.50f)
            quadraticTo(w * 0.50f, h * 0.12f, w * 0.92f, h * 0.50f)
            quadraticTo(w * 0.50f, h * 0.88f, w * 0.08f, h * 0.50f)
            close()
        }
        drawPath(arch, color = tint, style = stroke)
        drawCircle(color = tint, radius = h * 0.14f, center = Offset(w * 0.50f, h * 0.50f), style = stroke)
        if (!visible) {
            drawLine(
                color = tint,
                start = Offset(w * 0.18f, h * 0.84f),
                end = Offset(w * 0.82f, h * 0.16f),
                strokeWidth = 1.5.dp.toPx(),
                cap = StrokeCap.Round,
            )
        }
    }
}

/** Crisp geometric copy icon. */
@Composable
fun CopyIcon(tint: Color, modifier: Modifier = Modifier, size: Dp = 15.dp) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = Stroke(width = 1.35.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRoundRect(
            color = tint,
            topLeft = Offset(w * 0.34f, h * 0.30f),
            size = Size(w * 0.56f, h * 0.60f),
            cornerRadius = CornerRadius(2.dp.toPx()),
            style = stroke,
        )
        val back = Path().apply {
            moveTo(w * 0.28f, h * 0.66f)
            lineTo(w * 0.14f, h * 0.66f)
            lineTo(w * 0.14f, h * 0.12f)
            lineTo(w * 0.64f, h * 0.12f)
            lineTo(w * 0.64f, h * 0.24f)
        }
        drawPath(back, color = tint, style = stroke)
    }
}

/** Crisp geometric QR grid icon. */
@Composable
fun QrIcon(tint: Color, modifier: Modifier = Modifier, size: Dp = 15.dp) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = Stroke(width = 1.35.dp.toPx())
        val box = w * 0.34f
        drawRect(tint, topLeft = Offset(w * 0.10f, h * 0.10f), size = Size(box, box), style = stroke)
        drawRect(tint, topLeft = Offset(w * 0.56f, h * 0.10f), size = Size(box, box), style = stroke)
        drawRect(tint, topLeft = Offset(w * 0.10f, h * 0.56f), size = Size(box, box), style = stroke)
        drawRect(tint, topLeft = Offset(w * 0.58f, h * 0.58f), size = Size(w * 0.14f, h * 0.14f))
        drawRect(tint, topLeft = Offset(w * 0.76f, h * 0.76f), size = Size(w * 0.14f, h * 0.14f))
    }
}

/** Render a crisp, high-contrast QR bitmap using bundled ZXing core. */
@Composable
fun rememberQrBitmap(content: String, sizePx: Int = 512): ImageBitmap? = remember(content, sizePx) {
    if (content.isBlank()) return@remember null
    runCatching {
        val hints = EnumMap<EncodeHintType, Any>(EncodeHintType::class.java).apply {
            put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M)
            put(EncodeHintType.MARGIN, 1)
            put(EncodeHintType.CHARACTER_SET, "UTF-8")
        }
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val pixels = IntArray(sizePx * sizePx)
        val dark = 0xFF060705.toInt()
        val light = 0xFFFBFCFA.toInt()
        for (y in 0 until sizePx) {
            val rowOffset = y * sizePx
            for (x in 0 until sizePx) {
                pixels[rowOffset + x] = if (matrix.get(x, y)) dark else light
            }
        }
        Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
        }.asImageBitmap()
    }.getOrNull()
}

/** Deterministic key-colored avatar square drawn from the measured palette. */
@Composable
fun KeySquare(key: String, size: Dp = 40.dp) {
    val hue = key.take(6).toLongOrNull(16) ?: key.hashCode().toLong()
    val shade = SQUARES[(hue.toInt() and 0x7fffffff) % SQUARES.size]
    Box(
        modifier = Modifier
            .size(size)
            .background(shade, RoundedCornerShape(CONTROL_RADIUS))
            .border(1.dp, SageRule, RoundedCornerShape(CONTROL_RADIUS)),
    )
}

private val SQUARES = listOf(
    Color(0xFF98AE89),
    Color(0xFF899D7C),
    Color(0xFF8D9D89),
    Color(0xFFA4BF8F),
    Color(0xFFAE9A89),
    Color(0xFFAE89AA),
)

/** Where the app came from, for the one place that has to say it. */
@Composable
fun appContext() = LocalContext.current

/** Vertical stack with the design's spacing, so screens stop inventing it. */
@Composable
fun Stack(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(1.dp),
    ) {
        content()
    }
}

/**
 * The marks in the rail down the left of a Garden, in the order the design
 * file stacks them: the talk, the wall, the people, and the chain.
 *
 * The ordinal is the screen index the navigator keeps, so a jump from the
 * spotlight bar and a tap on the rail land on the same screen.
 */
enum class RailMark {
    /** A speech bubble: the Room, where the group talks. */
    Room,

    /** Two stacked cards: Posts, the wall of what the group shared. */
    Posts,

    /** A cube: the people in the Garden, and who is waiting at the door. */
    People,

    /** Three blocks: the chain this phone validates and what it holds. */
    Status,
}

/**
 * One mark of the rail, drawn rather than shipped as an image.
 *
 * The design file uses single-weight line icons in one colour and no fills,
 * and draws the chosen one heavier. Drawing them keeps the APK free of an
 * icon font, and the chosen state is the same geometry in the accent colour
 * and a thicker stroke instead of a second asset.
 */
@Composable
fun RailIcon(
    mark: RailMark,
    selected: Boolean,
    tint: Color,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(26.dp)) {
        val w = size.width
        val h = size.height
        val weight = if (selected) 2.2.dp.toPx() else 1.5.dp.toPx()
        val stroke = Stroke(width = weight, cap = StrokeCap.Round, join = StrokeJoin.Round)
        when (mark) {
            RailMark.Room -> {
                val bubble = Path().apply {
                    moveTo(w * 0.14f, h * 0.18f)
                    lineTo(w * 0.86f, h * 0.18f)
                    lineTo(w * 0.86f, h * 0.66f)
                    lineTo(w * 0.46f, h * 0.66f)
                    lineTo(w * 0.28f, h * 0.86f)
                    lineTo(w * 0.28f, h * 0.66f)
                    lineTo(w * 0.14f, h * 0.66f)
                    close()
                }
                drawPath(bubble, tint, style = stroke)
            }
            RailMark.Posts -> {
                drawRoundRect(
                    color = tint,
                    topLeft = Offset(w * 0.22f, h * 0.10f),
                    size = Size(w * 0.64f, h * 0.46f),
                    cornerRadius = CornerRadius(2.dp.toPx()),
                    style = stroke,
                )
                drawRoundRect(
                    color = tint,
                    topLeft = Offset(w * 0.12f, h * 0.40f),
                    size = Size(w * 0.64f, h * 0.46f),
                    cornerRadius = CornerRadius(2.dp.toPx()),
                    style = stroke,
                )
            }
            RailMark.People -> {
                // The cube the floor is tiled with, as a line drawing: a
                // hexagon with the three inner edges that make it read as a box.
                val cube = Path().apply {
                    moveTo(w * 0.50f, h * 0.08f)
                    lineTo(w * 0.88f, h * 0.29f)
                    lineTo(w * 0.88f, h * 0.71f)
                    lineTo(w * 0.50f, h * 0.92f)
                    lineTo(w * 0.12f, h * 0.71f)
                    lineTo(w * 0.12f, h * 0.29f)
                    close()
                }
                drawPath(cube, tint, style = stroke)
                drawLine(tint, Offset(w * 0.12f, h * 0.29f), Offset(w * 0.50f, h * 0.50f), weight, StrokeCap.Round)
                drawLine(tint, Offset(w * 0.88f, h * 0.29f), Offset(w * 0.50f, h * 0.50f), weight, StrokeCap.Round)
                drawLine(tint, Offset(w * 0.50f, h * 0.50f), Offset(w * 0.50f, h * 0.92f), weight, StrokeCap.Round)
            }
            RailMark.Status -> {
                val block = Size(w * 0.34f, h * 0.26f)
                val corner = CornerRadius(1.5.dp.toPx())
                drawRoundRect(tint, Offset(w * 0.33f, h * 0.12f), block, corner, style = stroke)
                drawRoundRect(tint, Offset(w * 0.12f, h * 0.50f), block, corner, style = stroke)
                drawRoundRect(tint, Offset(w * 0.54f, h * 0.50f), block, corner, style = stroke)
            }
        }
    }
}

/**
 * The rail: one column of marks, the current one in the accent colour on a
 * quiet tile, and a count beside a mark that has something waiting.
 *
 * Every mark is a 48 dp target: the icon is small, the tap is not.
 */
@Composable
fun GardenRail(
    current: RailMark,
    skin: Skin,
    onChoose: (RailMark) -> Unit,
    modifier: Modifier = Modifier,
    badges: Map<RailMark, Int> = emptyMap(),
) {
    val haptic = LocalHapticFeedback.current
    Column(
        modifier = modifier
            .width(RAIL_WIDTH)
            .fillMaxHeight()
            .background(skin.surface.copy(alpha = 0.88f))
            .padding(vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        RailMark.entries.forEach { mark ->
            val chosen = mark == current
            val badge = badges[mark] ?: 0
            Box(
                modifier = Modifier
                    .size(48.dp)
                    .background(
                        if (chosen) skin.surfaceRule.copy(alpha = 0.55f) else Color.Transparent,
                        RoundedCornerShape(CONTROL_RADIUS),
                    )
                    .heightIn(min = 48.dp)
                    .clickable(role = Role.Tab) {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onChoose(mark)
                    }
                    .semantics { contentDescription = mark.name },
                contentAlignment = Alignment.Center,
            ) {
                RailIcon(
                    mark = mark,
                    selected = chosen,
                    tint = if (chosen) skin.accentOnSurface else skin.surfaceInk,
                )
                if (badge > 0) {
                    Text(
                        text = badge.coerceAtMost(99).toString(),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (skin.isDark) Ink else Chalk,
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(top = 4.dp, end = 4.dp)
                            .background(skin.accentOnSurface, RoundedCornerShape(CONTROL_RADIUS))
                            .padding(horizontal = 4.dp),
                    )
                }
            }
        }
    }
}

/** The rail's width: a 48 dp target with a hair of air either side. */
internal val RAIL_WIDTH = 56.dp
