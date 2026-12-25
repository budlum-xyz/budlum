//! Branch addresses of x86-64 code.
//!
//! A call names its target by distance, so two calls of one function carry
//! different bytes. Before the machine reads code, the 32 bit distance after
//! E8, E9 and 0F 80 to 0F 8F is turned into the target's place in the file
//! and written highest byte first: calls of one function then carry the same
//! bytes. The map is one to one for every input, so it always turns back.

/// The distance after an opcode that ends at `at` (exclusive), as a place.
/// Distances that would leave `0..size` swap with the ones that wrap into
/// it, so every 32 bit value has exactly one image.
fn to_place(distance: i32, at: i64, size: i64) -> i32 {
    let d = i64::from(distance);
    if d >= -at && d < size - at {
        (d + at) as i32
    } else if d >= size - at && d < size {
        (d - size) as i32
    } else {
        distance
    }
}

fn to_distance(place: i32, at: i64, size: i64) -> i32 {
    let p = i64::from(place);
    if p >= 0 && p < size {
        (p - at) as i32
    } else if p >= -at && p < 0 {
        (p + size) as i32
    } else {
        place
    }
}

/// Whether the four bytes after `i` are a branch distance. `free` is the
/// first byte after the last field: a 0F inside a field is no opcode, and
/// it reads differently before and after the turn.
fn is_branch(code: &[u8], i: usize, free: usize) -> bool {
    match code.get(i) {
        Some(0xE8 | 0xE9) => true,
        Some(0x80..=0x8F) => i > free && code.get(i - 1) == Some(&0x0F),
        _ => false,
    }
}

fn walk(code: &mut [u8], turn: impl Fn([u8; 4], i64, i64) -> [u8; 4]) {
    let size = i64::try_from(code.len()).unwrap_or(i64::MAX).min(1 << 30);
    let (mut i, mut free) = (0, 0);
    while i + 4 < code.len() {
        if is_branch(code, i, free) {
            let field = [code[i + 1], code[i + 2], code[i + 3], code[i + 4]];
            let at = i64::try_from(i + 5).unwrap_or(i64::MAX).min(size);
            code[i + 1..i + 5].copy_from_slice(&turn(field, at, size));
            i += 5;
            free = i;
        } else {
            i += 1;
        }
    }
}

/// Turn every branch distance into a place.
pub fn to_places(code: &mut [u8]) {
    // The walk decides on bytes outside the fields only, and those are the
    // same before and after, so `to_distances` takes the same steps.
    walk(code, |f, at, size| {
        to_place(i32::from_le_bytes(f), at, size).to_be_bytes()
    });
}

/// Turn every place back into its distance.
pub fn to_distances(code: &mut [u8]) {
    walk(code, |f, at, size| {
        to_distance(i32::from_be_bytes(f), at, size).to_le_bytes()
    });
}
