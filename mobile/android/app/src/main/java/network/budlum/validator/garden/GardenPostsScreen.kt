package network.budlum.validator.garden

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import network.budlum.validator.R

/**
 * The wall: what the group shared rather than said.
 *
 * The design file keeps two columns apart - the talk, and a column of wide
 * cards each carrying a picture, the author's name in a small tag at the
 * bottom left, and a line of figures underneath. This is that column. The
 * chain decides what lands here: anything it filed as a `post` or an
 * `image`, newest first, the way the feed answers. The figures under a card
 * are the chain's own - the block, the size, whether this phone holds a
 * share and whether the bytes checked out - not a view count nobody
 * measured. Tapping a card opens its proof, the same sheet the Room uses.
 */
@Composable
fun PostsScreen(model: GardenModel) {
    val state = model.state
    val skin = model.skin
    var inspected by remember { mutableStateOf<ChatLine?>(null) }
    var fullImage by remember { mutableStateOf<ImageBitmap?>(null) }
    val picker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent(),
    ) { uri -> if (uri != null) model.sendFile(uri) }

    LaunchedEffect(Unit) {
        while (true) {
            model.readChat()
            delay(WALL_REFRESH_MS)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .navigationBarsPadding(),
    ) {
        ShareBar(skin = skin, enabled = !state.busy, onShare = { picker.launch("*/*") })
        Rule(skin = skin, color = skin.rule)
        Box(modifier = Modifier.weight(1f)) {
            if (state.posts.isEmpty()) {
                Column(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    GardenBrandMark(skin = skin, height = 20.dp, onSurface = false)
                    Label(
                        text = stringResource(R.string.g_nothing_shared),
                        skin = skin,
                        color = skin.muted,
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    itemsIndexed(state.posts, key = { _, post -> post.id }) { index, post ->
                        if (index > 0) {
                            // The file puts a small sparkle between two cards.
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 2.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                SparkleIcon(tint = skin.muted, size = 14.dp)
                            }
                        }
                        PostCard(
                            post = post,
                            skin = skin,
                            onInspect = { inspected = post },
                            onOpenImage = { bmp -> fullImage = bmp },
                        )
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
    }

    inspected?.let { post ->
        MessageProofDialog(
            line = post,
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
 * The one action of the wall: share a photo or a file. The paperclip lives
 * here and not in the Room's composer, because the file has it beside the
 * profile, over the column of cards, and because a file is a thing shared,
 * not a thing said.
 */
@Composable
private fun ShareBar(skin: Skin, enabled: Boolean, onShare: () -> Unit) {
    val haptic = LocalHapticFeedback.current
    val label = stringResource(R.string.g_share_post)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(skin.surface.copy(alpha = 0.92f))
            .heightIn(min = 48.dp)
            .clickable(enabled = enabled, role = Role.Button) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onShare()
            }
            .semantics { contentDescription = label }
            .padding(horizontal = 10.dp, vertical = 4.dp)
            .alpha(if (enabled) 1f else 0.5f),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(modifier = Modifier.size(48.dp), contentAlignment = Alignment.Center) {
            Image(
                painter = painterResource(R.drawable.icon_attach),
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                colorFilter = androidx.compose.ui.graphics.ColorFilter.tint(
                    if (skin.isDark) Page else Ink,
                ),
            )
        }
        Label(label, skin = skin, color = skin.surfaceInk)
    }
}

/**
 * One card of the wall, in the file's proportions: the picture edge to edge
 * inside a rounded card, the author's name in a small dark tag at the bottom
 * left, and the figures under the card in the small tracked label.
 */
@Composable
private fun PostCard(
    post: ChatLine,
    skin: Skin,
    onInspect: () -> Unit,
    onOpenImage: (ImageBitmap) -> Unit,
) {
    val shape = RoundedCornerShape(BUBBLE_RADIUS)
    Column(modifier = Modifier.fillMaxWidth()) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(if (skin.isDark) skin.surface else Chalk, shape)
                .border(1.dp, skin.surfaceRule, shape)
                .heightIn(min = 48.dp)
                .clickable(onClick = onInspect),
        ) {
            if (post.picture != null) {
                Image(
                    bitmap = post.picture,
                    contentDescription = post.caption,
                    contentScale = ContentScale.FillWidth,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 300.dp)
                        .clickable { onOpenImage(post.picture) },
                )
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, top = 18.dp, end = 16.dp, bottom = 34.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = post.text ?: post.caption.ifBlank { stringResource(R.string.g_a_file) },
                        style = MaterialTheme.typography.bodyMedium,
                        color = skin.surfaceInk,
                        maxLines = 8,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (post.text != null && post.caption.isNotBlank()) {
                        Label(post.caption, skin = skin)
                    }
                    Label(post.mime, skin = skin, color = skin.surfaceMuted)
                }
            }
            // The author's tag, where the file puts it.
            Text(
                text = post.who,
                style = MaterialTheme.typography.labelSmall,
                color = Chalk,
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(10.dp)
                    .background(Ink.copy(alpha = 0.78f), RoundedCornerShape(CHAT_CONTROL_RADIUS))
                    .padding(horizontal = 8.dp, vertical = 3.dp),
            )
        }
        Label(
            text = wallFigures(post),
            skin = skin,
            color = skin.muted,
            modifier = Modifier.padding(start = 4.dp, top = 4.dp),
        )
    }
}

/** The figures under a card: the chain's numbers, dash separated like the file's. */
@Composable
private fun wallFigures(post: ChatLine): String {
    val parts = mutableListOf(
        stringResource(R.string.g_block, post.height.toInt()),
        GardenLogic.formatBytes(post.size.toLong()),
    )
    if (post.heldHere) parts.add(stringResource(R.string.g_kept_here))
    if (post.verified) parts.add(stringResource(R.string.g_checked))
    return parts.joinToString("  -  ")
}

private const val WALL_REFRESH_MS = 4000L
