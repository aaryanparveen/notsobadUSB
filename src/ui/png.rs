//! A small PNG writer for the dev screenshot mode (no image crate): RGBA8, per-row filter
//! (None / Sub / Up / Paeth, whichever looks smallest), zlib with one fixed-Huffman deflate
//! block and greedy LZ77. UI screenshots are mostly flat colour, so this lands well under the
//! README's size budget without a real compressor.

/// Encodes `rgba` (`w * h * 4` bytes, row-major) as a PNG file.
pub fn encode(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), w as usize * h as usize * 4, "rgba length");
    let stride = w as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * h as usize);
    let zero = vec![0u8; stride];
    let mut cand = [
        vec![0u8; stride],
        vec![0u8; stride],
        vec![0u8; stride],
        vec![0u8; stride],
    ];
    for y in 0..h as usize {
        let row = &rgba[y * stride..(y + 1) * stride];
        let up = if y == 0 {
            &zero[..]
        } else {
            &rgba[(y - 1) * stride..y * stride]
        };
        for i in 0..stride {
            let a = if i >= 4 { row[i - 4] } else { 0 };
            let b = up[i];
            let c = if i >= 4 { up[i - 4] } else { 0 };
            cand[0][i] = row[i];
            cand[1][i] = row[i].wrapping_sub(a);
            cand[2][i] = row[i].wrapping_sub(b);
            cand[3][i] = row[i].wrapping_sub(paeth(a, b, c));
        }
        let cost = |v: &[u8]| {
            v.iter()
                .map(|&x| (x as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let best = (0..4).min_by_key(|&k| cost(&cand[k])).unwrap_or(0);
        raw.push([0u8, 1, 2, 4][best]);
        raw.extend_from_slice(&cand[best]);
    }

    let mut out = Vec::with_capacity(raw.len() / 8 + 1024);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA, deflate, adaptive filter, no interlace
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib(&raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i16 + b as i16 - c as i16;
    let (pa, pb, pc) = (
        (p - a as i16).abs(),
        (p - b as i16).abs(),
        (p - c as i16).abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, t) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate(data));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

struct Bits {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl Bits {
    /// `len` bits of `v`, least significant first (block header, extra bits).
    fn put(&mut self, v: u32, len: u32) {
        self.acc |= v << self.n;
        self.n += len;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }
    /// A Huffman code: most significant bit first.
    fn code(&mut self, code: u32, len: u32) {
        let r = code.reverse_bits() >> (32 - len);
        self.put(r, len);
    }
    fn lit(&mut self, sym: u32) {
        match sym {
            0..=143 => self.code(0x30 + sym, 8),
            144..=255 => self.code(0x190 + sym - 144, 9),
            256..=279 => self.code(sym - 256, 7),
            _ => self.code(0xC0 + sym - 280, 8),
        }
    }
}

const LBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// One final fixed-Huffman block; greedy matches over a 32 KiB window, hash chains capped.
fn deflate(data: &[u8]) -> Vec<u8> {
    const WIN: usize = 32 * 1024;
    const HBITS: u32 = 15;
    const NONE: usize = usize::MAX;
    let n = data.len();
    let mut b = Bits {
        out: Vec::with_capacity(n / 8 + 64),
        acc: 0,
        n: 0,
    };
    b.put(1, 1); // BFINAL
    b.put(1, 2); // BTYPE = fixed Huffman
    let mut head = vec![NONE; 1 << HBITS];
    let mut prev = vec![NONE; WIN];
    let hash = |i: usize| {
        (((data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32)
            .wrapping_mul(0x9E37_79B1)
            >> (32 - HBITS)) as usize
    };
    let insert = |i: usize, head: &mut Vec<usize>, prev: &mut Vec<usize>| {
        if i + 2 < n {
            let h = hash(i);
            prev[i % WIN] = head[h];
            head[h] = i;
        }
    };
    let mut i = 0;
    while i < n {
        let (mut best_len, mut best_dist) = (0usize, 0usize);
        if i + 2 < n {
            let max = (n - i).min(258);
            let mut cand = head[hash(i)];
            let mut depth = 0;
            while cand != NONE && i - cand < WIN && depth < 48 {
                let mut l = 0;
                while l < max && data[cand + l] == data[i + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = i - cand;
                    if l == max {
                        break;
                    }
                }
                cand = prev[cand % WIN];
                depth += 1;
            }
        }
        if best_len >= 3 {
            let li = LBASE
                .iter()
                .rposition(|&x| x as usize <= best_len)
                .unwrap_or(0);
            b.lit(257 + li as u32);
            b.put((best_len - LBASE[li] as usize) as u32, LEXTRA[li] as u32);
            let di = DBASE
                .iter()
                .rposition(|&x| x as usize <= best_dist)
                .unwrap_or(0);
            b.code(di as u32, 5);
            b.put((best_dist - DBASE[di] as usize) as u32, DEXTRA[di] as u32);
            for k in i..i + best_len {
                insert(k, &mut head, &mut prev);
            }
            i += best_len;
        } else {
            b.lit(data[i] as u32);
            insert(i, &mut head, &mut prev);
            i += 1;
        }
    }
    b.lit(256);
    if b.n > 0 {
        b.out.push(b.acc as u8);
    }
    b.out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal inflater for the one block type we write, to check the round trip.
    fn inflate_fixed(d: &[u8]) -> Vec<u8> {
        let mut pos = 0usize;
        let mut bit = || {
            let v = (d[pos / 8] >> (pos % 8)) & 1;
            pos += 1;
            v as u32
        };
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(bit(), 1, "final block");
        assert_eq!(bit() | bit() << 1, 1, "fixed Huffman");
        let read = |bit: &mut dyn FnMut() -> u32, n: u32| (0..n).fold(0, |v, k| v | bit() << k);
        loop {
            let mut c = 0;
            for _ in 0..7 {
                c = c << 1 | bit();
            }
            let sym = if c <= 0x17 {
                256 + c
            } else {
                c = c << 1 | bit();
                if (0x30..=0xBF).contains(&c) {
                    c - 0x30
                } else if (0xC0..=0xC7).contains(&c) {
                    280 + c - 0xC0
                } else {
                    c = c << 1 | bit();
                    144 + c - 0x190
                }
            };
            match sym {
                0..=255 => out.push(sym as u8),
                256 => break,
                _ => {
                    let li = (sym - 257) as usize;
                    let len = LBASE[li] as usize + read(&mut bit, LEXTRA[li] as u32) as usize;
                    let mut dc = 0;
                    for _ in 0..5 {
                        dc = dc << 1 | bit();
                    }
                    let dist = DBASE[dc as usize] as usize
                        + read(&mut bit, DEXTRA[dc as usize] as u32) as usize;
                    for _ in 0..len {
                        out.push(out[out.len() - dist]);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn checksums() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn deflate_round_trips() {
        let mut data = Vec::new();
        for i in 0..70_000u32 {
            data.push(if i % 1000 < 600 {
                7
            } else {
                (i * 31 % 251) as u8
            });
        }
        data.extend_from_slice(b"abcabcabcabcabc hello hello hello");
        assert_eq!(inflate_fixed(&deflate(&data)), data);
        assert_eq!(inflate_fixed(&deflate(b"")), b"");
        assert_eq!(inflate_fixed(&deflate(b"ab")), b"ab");
    }

    #[test]
    fn png_layout() {
        let px: Vec<u8> = (0..3 * 2 * 4).map(|i| i as u8).collect();
        let png = encode(3, 2, &px);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..24], &[0, 0, 0, 3, 0, 0, 0, 2]);
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }
}
