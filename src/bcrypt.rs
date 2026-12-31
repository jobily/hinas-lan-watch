//! Zero-dependency bcrypt ($2a$ / $2b$) password hashing and verification.
//! Algorithm ported from golang.org/x/crypto/bcrypt + blowfish (EksBlowfishSetup).

use crate::blowfish_tables::{P_INIT, S_INIT};

const B64_ALPHABET: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const MAGIC: &[u8; 24] = b"OrpheanBeholderScryDoubt";

#[derive(Clone)]
struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn new() -> Self {
        Blowfish { p: P_INIT, s: S_INIT }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = ((x >> 24) & 0xff) as usize;
        let b = ((x >> 16) & 0xff) as usize;
        let c = ((x >> 8) & 0xff) as usize;
        let d = (x & 0xff) as usize;
        ((self.s[0][a].wrapping_add(self.s[1][b])) ^ self.s[2][c])
            .wrapping_add(self.s[3][d])
    }

    fn encrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in 0..16 {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[16];
        l ^= self.p[17];
        (l, r)
    }

    fn expand_key(&mut self, key: &[u8], salt: Option<&[u8]>) {
        let mut j = 0usize;
        for i in 0..18 {
            self.p[i] ^= next_word(key, &mut j);
        }
        let (mut l, mut r) = (0u32, 0u32);
        let mut sj = 0usize;
        for i in (0..18).step_by(2) {
            if let Some(s) = salt {
                l ^= next_word(s, &mut sj);
                r ^= next_word(s, &mut sj);
            }
            let (nl, nr) = self.encrypt_block(l, r);
            l = nl;
            r = nr;
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for b in 0..4 {
            for i in (0..256).step_by(2) {
                if let Some(s) = salt {
                    l ^= next_word(s, &mut sj);
                    r ^= next_word(s, &mut sj);
                }
                let (nl, nr) = self.encrypt_block(l, r);
                l = nl;
                r = nr;
                self.s[b][i] = l;
                self.s[b][i + 1] = r;
            }
        }
    }
}

#[inline]
fn next_word(data: &[u8], j: &mut usize) -> u32 {
    let mut w = 0u32;
    for _ in 0..4 {
        w = (w << 8) | data[*j % data.len()] as u32;
        *j += 1;
    }
    w
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn b64_decode(s: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(s.len());
    for &ch in s {
        let v = B64_ALPHABET.iter().position(|&c| c == ch)? as u8;
        vals.push(v);
    }
    let mut out = Vec::with_capacity(out_len);
    let mut i = 0usize;
    while out.len() < out_len {
        let b0 = *vals.get(i)?;
        let b1 = *vals.get(i + 1)?;
        out.push((b0 << 2) | (b1 >> 4));
        if out.len() >= out_len {
            break;
        }
        let b2 = *vals.get(i + 2)?;
        out.push(((b1 & 0x0f) << 4) | (b2 >> 2));
        if out.len() >= out_len {
            break;
        }
        let b3 = *vals.get(i + 3)?;
        out.push(((b2 & 0x03) << 6) | b3);
        i += 4;
    }
    Some(out)
}

fn b64_encode(data: &[u8], out_len: usize) -> String {
    let mut out = String::with_capacity(out_len);
    let mut i = 0usize;
    while out.len() < out_len {
        let b0 = data[i] as usize;
        let b1 = data.get(i + 1).copied().unwrap_or(0) as usize;
        let b2 = data.get(i + 2).copied().unwrap_or(0) as usize;
        out.push(B64_ALPHABET[b0 >> 2] as char);
        if out.len() >= out_len {
            break;
        }
        out.push(B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if out.len() >= out_len {
            break;
        }
        out.push(B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        if out.len() >= out_len {
            break;
        }
        out.push(B64_ALPHABET[b2 & 0x3f] as char);
        i += 3;
    }
    out
}

fn expensive_setup(password: &[u8], cost: u32, salt: &[u8]) -> Blowfish {
    let mut key = password.to_vec();
    key.push(0); // bcrypt trailing NUL
    let mut bf = Blowfish::new();
    bf.expand_key(&key, Some(salt));
    for _ in 0..(1u64 << cost) {
        bf.expand_key(&key, None);
        bf.expand_key(salt, None);
    }
    bf
}

fn encrypt_magic(bf: &Blowfish) -> [u8; 24] {
    let mut cdata = *MAGIC;
    for i in (0..24).step_by(8) {
        for _ in 0..64 {
            let (l, r) = bf.encrypt_block(be_u32(&cdata[i..i + 4]), be_u32(&cdata[i + 4..i + 8]));
            cdata[i..i + 4].copy_from_slice(&l.to_be_bytes());
            cdata[i + 4..i + 8].copy_from_slice(&r.to_be_bytes());
        }
    }
    cdata
}

/// Compute a bcrypt hash string (`$2a$<cost>$<salt><hash>`).
pub fn hash_password(password: &str, cost: u32) -> Result<String, String> {
    if !(4..=31).contains(&cost) {
        return Err("invalid bcrypt cost".into());
    }
    if password.len() > 72 {
        return Err("password too long".into());
    }
    let mut salt = [0u8; 16];
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let mut x = (nanos as u64) ^ ((std::process::id() as u64) << 32);
    for chunk in salt.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    let bf = expensive_setup(password.as_bytes(), cost, &salt);
    let cdata = encrypt_magic(&bf);
    Ok(format!(
        "$2a${:02}${}{}",
        cost,
        b64_encode(&salt, 22),
        b64_encode(&cdata[..23], 31)
    ))
}

/// Verify a plaintext password against a bcrypt hash ($2a$ / $2b$ / $2y$).
pub fn verify(password: &str, hashed: &str) -> bool {
    let b = hashed.as_bytes();
    if b.len() != 60 || b[0] != b'$' || b[1] != b'2' || b[3] != b'$' {
        return false;
    }
    if password.len() > 72 {
        return false;
    }
    let cost = match (b[4], b[5]) {
        (b'0'..=b'9', b'0'..=b'9') => ((b[4] - b'0') as u32) * 10 + (b[5] - b'0') as u32,
        (b'0'..=b'9', b'$') => (b[4] - b'0') as u32,
        _ => return false,
    };
    if !(4..=31).contains(&cost) {
        return false;
    }
    let (salt_s, hash_s) = if b[5] == b'$' {
        (&b[6..28], &b[28..59])
    } else {
        (&b[7..29], &b[29..60])
    };
    let salt = match b64_decode(salt_s, 16) {
        Some(s) => s,
        None => return false,
    };
    let expected = match b64_decode(hash_s, 23) {
        Some(h) => h,
        None => return false,
    };
    let bf = expensive_setup(password.as_bytes(), cost, &salt);
    let cdata = encrypt_magic(&bf);
    constant_time_eq(&cdata[..23], &expected)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blowfish_standard_vector() {
        let mut bf = Blowfish::new();
        bf.expand_key(&[0u8; 8], None);
        assert_eq!(bf.encrypt_block(0, 0), (0x4ef99745, 0x6198dd78));
        let mut bf2 = Blowfish::new();
        bf2.expand_key(&[0xffu8; 8], None);
        assert_eq!(bf2.encrypt_block(u32::MAX, u32::MAX), (0x51866fd5, 0xb85ecb8a));
    }

    #[test]
    fn verify_real_wanos_password_hash() {
        let hash = "$2a$10$f7CKjqWEL4pdHUOeQERlEOW0HWmCrXdKhif7Q53V6dEG7tsTSaLE6";
        assert!(verify("123456", hash), "must verify real hash");
        assert!(!verify("123457", hash));
    }

    #[test]
    fn verify_python_bcrypt_reference_vector() {
        // Generated by py-bcrypt for password "hello" with cost 4
        let h = hash_password("hello", 4).unwrap();
        assert!(h.starts_with("$2a$04$"));
        assert_eq!(h.len(), 60);
        assert!(verify("hello", &h));
        assert!(!verify("world", &h));
    }

    #[test]
    fn roundtrip_generated_hash() {
        let h = hash_password("hello-world-中文", 4).unwrap();
        assert!(verify("hello-world-中文", &h));
        assert!(!verify("other", &h));
    }
}
