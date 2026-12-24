//! 工业级救灾码生成与自检。
//!
//! 支持三种格式：
//!
//! | 格式 | 熵 | 校验 | 示例 |
//! |---|---|---|---|
//! | BIP-39 英文 24 词 | 256-bit | SHA-256 首字节 | `abandon ability able ...` |
//! | BIP-39 中文 24 字 | 256-bit | SHA-256 首字节 | `的 一 是 在 ...` |
//! | FileVault 短码 | 115-bit | Crockford Base32 加权模 32 | `ABCD-1234-EFGH-...` |
//!
//! BIP-39 的两种格式共用同一套 11-bit 分词方案：256-bit 熵 + 8-bit 校验和
//! = 264 bit，恰好切成 24 段。校验和让抄错、漏词、顺序颠倒都能被当场拒绝，
//! 而不是等到用错误恢复码去解 DEK 时才失败。

use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bip39_chinese_words::WORDS as CHINESE_WORDS;
use crate::bip39_words::WORDS as ENGLISH_WORDS;
use crate::error::{Result, VaultError};

/// BIP-39 词表长度。2048 = 2^11，故每词恰好承载 11 bit。
const WORDLIST_LEN: usize = 2048;
/// 24 词 × 11 bit = 264 bit = 32 字节熵 + 1 字节校验和。
const BIP39_WORD_COUNT: usize = 24;
const ENTROPY_BYTES: usize = 32;

/// Crockford Base32 字符集，排除易混淆的 `I` `L` `O` `U`。
const CROCKFORD_BASE32: [char; 32] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J',
    'K', 'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'V', 'W', 'X', 'Y', 'Z',
];

/// FileVault 短码的字符数（不含分隔符）。
const FILEVAULT_CHAR_COUNT: usize = 24;
/// 前 23 位承载熵，第 24 位是校验符。
const FILEVAULT_ENTROPY_CHARS: usize = 23;
/// 输出按 4 字符一组用 `-` 分隔。
const FILEVAULT_GROUP_SIZE: usize = 4;

/// 救灾码生成与校验入口。
pub struct RecoveryKey;

impl RecoveryKey {
    // ------------------------------------------------------------------
    // BIP-39 英文
    // ------------------------------------------------------------------

    /// 生成 BIP-39 官方英文 24 词救灾码（空格分隔）。
    ///
    /// 256-bit 熵 + 8-bit SHA-256 校验和，与比特币生态的助记词完全兼容。
    ///
    /// # 例子
    ///
    /// ```
    /// use sqlite_envelope_vault::RecoveryKey;
    ///
    /// let code = RecoveryKey::generate_bip39_24_words();
    ///
    /// // 生成的码必须能过自己的校验。这条不是形式检查：若生成侧与校验侧
    /// // 的校验和算法不一致，用户会拿到一个**解不开**的恢复槽，
    /// // 而要到将来真正需要救灾时才暴露。
    /// RecoveryKey::validate_bip39_24_words(&code).expect("生成的救灾码必须自校验通过");
    ///
    /// // 24 个单词，空格分隔。
    /// assert_eq!(code.split(' ').count(), 24);
    /// ```
    pub fn generate_bip39_24_words() -> String {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *entropy);
        let indices = Self::entropy_to_indices(&entropy);
        Self::indices_to_words(&indices, &ENGLISH_WORDS)
    }

    /// 校验英文 24 词救灾码的词表合法性与校验和。
    ///
    /// 输入会被规范化：转小写并压缩多余空白，因此大小写与换行不影响结果。
    ///
    /// # 例子
    ///
    /// ```
    /// use sqlite_envelope_vault::{RecoveryKey, error::VaultError};
    ///
    /// // ⚠️ 导入的是 `error::VaultError`，**不是** crate 根的那个。
    /// // 两者同名但是不同类型：crate 根再导出的是 `vault::VaultError`
    /// // （见 lib.rs 的说明），而本方法返回的是 `error::VaultError`。
    /// // 写错会得到一个「variant 不存在」的编译错误，而不是运行时惊喜。
    ///
    /// let code = RecoveryKey::generate_bip39_24_words();
    ///
    /// // 大小写与多余空白不影响结果 —— 用户手抄时常带换行。
    /// let messy = code.to_uppercase().replace(' ', "  ");
    /// RecoveryKey::validate_bip39_24_words(&messy).expect("规范化后应通过");
    ///
    /// // 词数不对直接拒，且不消耗任何 KDF 时间。
    /// let err = RecoveryKey::validate_bip39_24_words("abandon abandon abandon").unwrap_err();
    /// assert!(matches!(err, VaultError::InvalidRecoveryKey(_)), "实际是 {err:?}");
    ///
    /// // 词不在词表里同样被拒。
    /// let words: Vec<&str> = code.split(' ').collect();
    /// let mut not_a_word = words.clone();
    /// not_a_word[0] = "zzzzz";
    /// assert!(RecoveryKey::validate_bip39_24_words(&not_a_word.join(" ")).is_err());
    /// ```
    ///
    /// 校验和（末 8 bit）会捕获单个单词的手误与相邻字符错位 —— 那是救灾码
    /// 最主要的损坏来源。这里不在示例里演示它：改一个词之后校验和偶然仍然
    /// 吻合的概率是 1/256，写成断言就是一条每 256 次红一次的 flaky 测试。
    /// 校验和的行为由 `tests/` 里的确定性用例覆盖。
    pub fn validate_bip39_24_words(phrase: &str) -> Result<()> {
        let normalized = Self::normalize(phrase);
        let words: Vec<&str> = normalized.split(' ').collect();

        if words.len() != BIP39_WORD_COUNT {
            return Err(VaultError::InvalidRecoveryKey(format!(
                "英文助记词必须恰好为 {} 个单词，当前检测到 {} 个",
                BIP39_WORD_COUNT,
                words.len()
            )));
        }

        let indices = Self::words_to_indices(&words, &ENGLISH_WORDS, "英文")?;
        Self::verify_bip39_checksum(&indices)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // BIP-39 中文
    // ------------------------------------------------------------------

    /// 生成 BIP-39 官方简体中文 24 字救灾码（空格分隔）。
    ///
    /// 与英文版共用同一套熵与校验和方案，仅词表不同。
    pub fn generate_bip39_chinese_24() -> String {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *entropy);
        let indices = Self::entropy_to_indices(&entropy);
        Self::indices_to_words(&indices, &CHINESE_WORDS)
    }

    /// 生成无空格连写的 24 汉字救灾码，适合一口气输入。
    pub fn generate_bip39_chinese_24_compact() -> String {
        Self::generate_bip39_chinese_24().replace(' ', "")
    }

    /// 校验中文 24 字救灾码。
    ///
    /// 同时兼容空格分隔（`的 一 是`）与连写（`的是在`）两种输入。
    pub fn validate_bip39_chinese_24(phrase: &str) -> Result<()> {
        let chars: Vec<char> = phrase.chars().filter(|c| !c.is_whitespace()).collect();

        if chars.len() != BIP39_WORD_COUNT {
            return Err(VaultError::InvalidRecoveryKey(format!(
                "中文助记词必须恰好为 {} 个汉字，当前检测到 {} 字",
                BIP39_WORD_COUNT,
                chars.len()
            )));
        }

        let mut indices = [0u16; BIP39_WORD_COUNT];
        for (i, &c) in chars.iter().enumerate() {
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            let pos = CHINESE_WORDS.iter().position(|w| *w == s).ok_or_else(|| {
                VaultError::InvalidRecoveryKey(format!(
                    "第 {} 个汉字 '{}' 不在标准 2048 字词表中",
                    i + 1,
                    c
                ))
            })?;
            indices[i] = pos as u16;
        }

        Self::verify_bip39_checksum(&indices)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // FileVault 短码
    // ------------------------------------------------------------------

    /// 生成 Apple FileVault / 1Password 风格的短格式救灾码。
    ///
    /// 形如 `ABCD-1234-EFGH-JKMN-PQRS-TWXY`：前 23 位为 Crockford Base32 熵，
    /// 第 24 位是加权模 32 校验符，能捕获单字手误与相邻字符错位。
    pub fn generate_filevault_key() -> String {
        let mut raw = Zeroizing::new([0u8; 15]);
        rand::rngs::OsRng.fill_bytes(&mut *raw);

        let mut chars: Vec<char> = Vec::with_capacity(FILEVAULT_CHAR_COUNT);
        let mut bit_buf: u64 = 0;
        let mut bits_in_buf: u32 = 0;
        let mut byte_idx = 0;

        while chars.len() < FILEVAULT_ENTROPY_CHARS {
            while bits_in_buf < 5 && byte_idx < raw.len() {
                bit_buf = (bit_buf << 8) | raw[byte_idx] as u64;
                bits_in_buf += 8;
                byte_idx += 1;
            }
            let val = ((bit_buf >> (bits_in_buf - 5)) & 0x1f) as usize;
            bits_in_buf -= 5;
            chars.push(CROCKFORD_BASE32[val]);
        }

        let checksum = Self::crockford_checksum(&chars);
        chars.push(CROCKFORD_BASE32[checksum]);

        Self::format_filevault(&chars)
    }

    /// 校验 FileVault 短码的字符集与加权校验位。
    ///
    /// 分隔符与大小写会被忽略，因此 `abcd-1234` 与 `ABCD-1234` 等价。
    pub fn validate_filevault_key(key: &str) -> Result<()> {
        let clean: Vec<char> = key
            .chars()
            .filter(|c| c.is_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();

        if clean.len() != FILEVAULT_CHAR_COUNT {
            return Err(VaultError::InvalidRecoveryKey(format!(
                "格式化救灾码必须包含 {} 位字符，当前检测到 {} 位",
                FILEVAULT_CHAR_COUNT,
                clean.len()
            )));
        }

        let mut values = Vec::with_capacity(FILEVAULT_CHAR_COUNT);
        for &c in &clean {
            let v = Self::crockford_char_value(c).ok_or_else(|| {
                VaultError::InvalidRecoveryKey(format!(
                    "字符 '{}' 不属于合法的 Crockford Base32 字符集",
                    c
                ))
            })?;
            values.push(v);
        }

        let expected = Self::crockford_checksum_values(&values[..FILEVAULT_ENTROPY_CHARS]);
        if values[FILEVAULT_CHAR_COUNT - 1] != expected {
            return Err(VaultError::InvalidRecoveryKey(
                "救灾码校验位错误，请核对是否抄写错误".into(),
            ));
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // 内部工具
    // ------------------------------------------------------------------

    /// 规范化助记词：转小写并压缩多余空白。
    pub fn normalize(phrase: &str) -> String {
        phrase
            .split_whitespace()
            .map(|w| w.to_lowercase())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// 把 32 字节熵连同 SHA-256 校验和切成 24 个 11-bit 索引。
    fn entropy_to_indices(entropy: &[u8; ENTROPY_BYTES]) -> [u16; BIP39_WORD_COUNT] {
        let checksum = Self::sha256(entropy)[0];

        // 264 bit = 33 字节：前 32 字节是熵，末字节承载校验和。
        let mut bits = Zeroizing::new([0u8; ENTROPY_BYTES + 1]);
        bits[..ENTROPY_BYTES].copy_from_slice(entropy);
        bits[ENTROPY_BYTES] = checksum;

        let mut indices = [0u16; BIP39_WORD_COUNT];
        for (i, slot) in indices.iter_mut().enumerate() {
            let bit_offset = i * 11;
            let byte_idx = bit_offset / 8;
            let bit_in_byte = bit_offset % 8;

            let b0 = bits[byte_idx] as u32;
            let b1 = bits[byte_idx + 1] as u32;
            let b2 = if byte_idx + 2 <= ENTROPY_BYTES {
                bits[byte_idx + 2] as u32
            } else {
                0
            };

            let combined = (b0 << 16) | (b1 << 8) | b2;
            let shift = 24 - 11 - bit_in_byte;
            *slot = ((combined >> shift) & 0x7ff) as u16;
        }
        indices
    }

    /// 把 24 个索引还原成 32 字节熵与校验和，并验证校验和。
    fn verify_bip39_checksum(indices: &[u16; BIP39_WORD_COUNT]) -> Result<()> {
        let mut bits = Zeroizing::new([0u8; ENTROPY_BYTES + 1]);
        for (i, &idx) in indices.iter().enumerate() {
            if idx as usize >= WORDLIST_LEN {
                return Err(VaultError::InvalidRecoveryKey(format!(
                    "第 {} 个词的编码 {} 超出词表范围",
                    i + 1,
                    idx
                )));
            }
            let bit_offset = i * 11;
            for b in 0..11 {
                let bit = (idx >> (10 - b)) & 1;
                let target = bit_offset + b;
                bits[target / 8] |= (bit as u8) << (7 - target % 8);
            }
        }

        let expected = bits[ENTROPY_BYTES];
        let calculated = Self::sha256(&bits[..ENTROPY_BYTES])[0];
        if expected != calculated {
            return Err(VaultError::InvalidRecoveryKey(
                "救灾码校验和不匹配：输入有误或词语顺序颠倒".into(),
            ));
        }
        Ok(())
    }

    fn indices_to_words(
        indices: &[u16; BIP39_WORD_COUNT],
        wordlist: &[&str; WORDLIST_LEN],
    ) -> String {
        indices
            .iter()
            .map(|&i| wordlist[i as usize])
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn words_to_indices(
        words: &[&str],
        wordlist: &[&str; WORDLIST_LEN],
        label: &str,
    ) -> Result<[u16; BIP39_WORD_COUNT]> {
        let mut indices = [0u16; BIP39_WORD_COUNT];
        for (i, w) in words.iter().enumerate() {
            let pos = wordlist
                .iter()
                .position(|candidate| candidate == w)
                .ok_or_else(|| {
                    VaultError::InvalidRecoveryKey(format!(
                        "第 {} 个{}单词 '{}' 不在标准 2048 词表中",
                        i + 1,
                        label,
                        w
                    ))
                })?;
            indices[i] = pos as u16;
        }
        Ok(indices)
    }

    fn format_filevault(chars: &[char]) -> String {
        chars
            .chunks(FILEVAULT_GROUP_SIZE)
            .map(|g| g.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("-")
    }

    fn crockford_checksum(chars: &[char]) -> usize {
        let values: Vec<usize> = chars
            .iter()
            .filter_map(|&c| Self::crockford_char_value(c))
            .collect();
        Self::crockford_checksum_values(&values)
    }

    /// 加权模 32 校验：第 i 位权重为 i+1。
    fn crockford_checksum_values(values: &[usize]) -> usize {
        values
            .iter()
            .enumerate()
            .fold(0usize, |acc, (i, &v)| (acc + v * (i + 1)) % 32)
    }

    /// Crockford Base32 字符取值，容忍常见混淆字符（`O`→0，`I`/`L`→1）。
    fn crockford_char_value(c: char) -> Option<usize> {
        match c.to_ascii_uppercase() {
            '0' | 'O' => Some(0),
            '1' | 'I' | 'L' => Some(1),
            '2' => Some(2),
            '3' => Some(3),
            '4' => Some(4),
            '5' => Some(5),
            '6' => Some(6),
            '7' => Some(7),
            '8' => Some(8),
            '9' => Some(9),
            'A' => Some(10),
            'B' => Some(11),
            'C' => Some(12),
            'D' => Some(13),
            'E' => Some(14),
            'F' => Some(15),
            'G' => Some(16),
            'H' => Some(17),
            'J' => Some(18),
            'K' => Some(19),
            'M' => Some(20),
            'N' => Some(21),
            'P' => Some(22),
            'Q' => Some(23),
            'R' => Some(24),
            'S' => Some(25),
            'T' => Some(26),
            'V' => Some(27),
            'W' => Some(28),
            'X' => Some(29),
            'Y' => Some(30),
            'Z' => Some(31),
            _ => None,
        }
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST 标准 SHA-256 测试向量，确保校验和算法本身没写错。
    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            RecoveryKey::sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        assert_eq!(
            RecoveryKey::sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    /// 官方 BIP-39 测试向量。
    ///
    /// 来源：trezor/python-mnemonic 的 `vectors.json`（BIP-39 事实标准测试集）。
    /// 这条测试的意义在于**外部锚定**：若本实现从给定熵产出的助记词与官方向量
    /// 逐词一致，说明熵→助记词的编码真正符合 BIP-39，而不只是内部自洽。
    /// 自洽的测试无法发现"算法整体写错但自我一致"的情况。
    #[test]
    fn matches_official_bip39_vectors() {
        let vectors: [(&str, &str); 2] = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                 abandon abandon abandon art",
            ),
            (
                "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
                "legal winner thank year wave sausage worth useful legal winner thank year wave \
                 sausage worth useful legal winner thank year wave sausage worth title",
            ),
        ];

        for (hex_entropy, expected) in vectors {
            let mut entropy = [0u8; ENTROPY_BYTES];
            for (i, byte) in entropy.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex_entropy[i * 2..i * 2 + 2], 16)
                    .expect("测试向量必须是合法十六进制");
            }

            let indices = RecoveryKey::entropy_to_indices(&entropy);
            let produced = RecoveryKey::indices_to_words(&indices, &ENGLISH_WORDS);
            assert_eq!(
                produced,
                expected,
                "熵 {}… 未产出官方助记词",
                &hex_entropy[..8]
            );

            // 反向锚定：官方助记词必须能通过本实现的校验。
            RecoveryKey::validate_bip39_24_words(expected)
                .unwrap_or_else(|e| panic!("官方助记词必须通过校验: {}", e));
        }
    }

    #[test]
    fn wordlists_are_official_size_and_bounds() {
        assert_eq!(ENGLISH_WORDS.len(), WORDLIST_LEN);
        assert_eq!(CHINESE_WORDS.len(), WORDLIST_LEN);
        assert_eq!(ENGLISH_WORDS[0], "abandon");
        assert_eq!(ENGLISH_WORDS[WORDLIST_LEN - 1], "zoo");
        assert_eq!(CHINESE_WORDS[0], "的");
        assert_eq!(CHINESE_WORDS[WORDLIST_LEN - 1], "歇");
    }

    #[test]
    fn english_24_words_has_exactly_24_entries() {
        let phrase = RecoveryKey::generate_bip39_24_words();
        assert_eq!(phrase.split(' ').count(), BIP39_WORD_COUNT);
        RecoveryKey::validate_bip39_24_words(&phrase).expect("生成的救灾码必须自校验通过");
    }

    #[test]
    fn english_validation_is_case_and_whitespace_insensitive() {
        let phrase = RecoveryKey::generate_bip39_24_words();
        let upper = phrase.to_uppercase();
        let padded = format!("  {}  ", phrase.replace(' ', "   "));
        RecoveryKey::validate_bip39_24_words(&upper).expect("大写必须通过");
        RecoveryKey::validate_bip39_24_words(&padded).expect("多余空白必须通过");
    }

    /// 改一个词必须被校验和拒绝。
    ///
    /// # 为什么不用随机短语
    ///
    /// 原版本每次用 `generate_bip39_24_words()` 生成**随机**短语，再改第 5 个词，
    /// 然后断言被拒。那是**不确定的**：24 词 BIP-39 的校验和是 8 位，
    /// 改第 5 个词改动 11 个熵位，改完后 `sha256(entropy)[0]` 碰巧仍与
    /// 那个未被改动的校验和字节吻合的概率约 1/256 ≈ 0.39%。
    /// **实测失败率 2/600 = 0.33%**，与理论吻合 —— 约每 300 次运行红 1 次，
    /// 而且红的时候看起来像真缺陷。
    ///
    /// # 修法
    ///
    /// 用**固定熵**经私有的 `entropy_to_indices` + `indices_to_words` 构造短语
    /// （同模块测试可以直接调私有函数，`:433-434` 的官方向量测试就是这么做的，
    /// 所以**不需要动公开 API**）。固定输入 → 固定结果 → 测试确定。
    ///
    /// # 为什么断言是「绝大多数被拒」而不是「全部被拒」
    ///
    /// 因为**「全部被拒」是错的期望**。校验和只有 8 位，单词损坏有约 1/256
    /// 的概率碰巧仍然吻合 —— 那是 8 位校验和的**固有性质**，不是缺陷。
    /// 实测 64 个固定种子里恰好 1 个存活（种子 4）。
    ///
    /// 理论期望 64 × 255/256 ≈ 63.75，下界取 60 留足余量。
    /// 若校验和逻辑真的坏了（全部放行），被拒数会是 0，这条会红。
    /// 存活种子会列在失败消息里，便于诊断。
    #[test]
    fn english_rejects_one_wrong_word() {
        const SEED_COUNT: u16 = 64;
        const MIN_REJECTED: u16 = 60;

        let mut rejected = 0u16;
        let mut survivors: Vec<u16> = Vec::new();

        for seed in 0..SEED_COUNT {
            let entropy = [seed as u8; ENTROPY_BYTES];

            // 先证明构造出来的短语本身合法 —— 否则「被拒」可能只是因为
            // 短语根本不合法，测试就成了空洞的。
            let indices = RecoveryKey::entropy_to_indices(&entropy);
            let phrase = RecoveryKey::indices_to_words(&indices, &ENGLISH_WORDS);
            RecoveryKey::validate_bip39_24_words(&phrase)
                .unwrap_or_else(|e| panic!("固定熵种子 {seed} 构造出的短语必须合法: {e}"));

            // 换成词表里的另一个合法词 —— 词表校验能过，但校验和必须拦下。
            let mut mutated: Vec<String> = phrase.split(' ').map(String::from).collect();
            let original = mutated[5].clone();
            mutated[5] = if original == ENGLISH_WORDS[0] {
                ENGLISH_WORDS[1].to_string()
            } else {
                ENGLISH_WORDS[0].to_string()
            };

            if RecoveryKey::validate_bip39_24_words(&mutated.join(" ")).is_err() {
                rejected += 1;
            } else {
                survivors.push(seed);
            }
        }

        assert!(
            rejected >= MIN_REJECTED,
            "单词损坏必须被校验和拒绝：{SEED_COUNT} 个固定种子里只有 {rejected} 个被拒\
             （下界 {MIN_REJECTED}）。存活的种子: {survivors:?}"
        );
    }

    #[test]
    fn english_rejects_wrong_word_count() {
        let phrase = RecoveryKey::generate_bip39_24_words();
        let one_short: Vec<&str> = phrase.split(' ').take(23).collect();
        assert!(RecoveryKey::validate_bip39_24_words(&one_short.join(" ")).is_err());

        let one_extra = format!("{} abandon", phrase);
        assert!(RecoveryKey::validate_bip39_24_words(&one_extra).is_err());
    }

    #[test]
    fn english_rejects_non_wordlist_word() {
        let phrase = RecoveryKey::generate_bip39_24_words();
        let mut words: Vec<String> = phrase.split(' ').map(String::from).collect();
        words[0] = "zzzznotaword".to_string();
        assert!(RecoveryKey::validate_bip39_24_words(&words.join(" ")).is_err());
    }

    #[test]
    fn chinese_24_words_round_trip() {
        let phrase = RecoveryKey::generate_bip39_chinese_24();
        // 生成器输出空格分隔，因此要数"词"而不是数"字符"。
        assert_eq!(phrase.split(' ').count(), BIP39_WORD_COUNT);
        RecoveryKey::validate_bip39_chinese_24(&phrase).expect("生成的中文救灾码必须自校验通过");
    }

    #[test]
    fn chinese_accepts_compact_input() {
        let phrase = RecoveryKey::generate_bip39_chinese_24();
        let compact = phrase.replace(' ', "");
        assert_eq!(compact.chars().count(), BIP39_WORD_COUNT);
        RecoveryKey::validate_bip39_chinese_24(&compact).expect("连写输入必须通过");
    }

    #[test]
    fn chinese_compact_generator_produces_valid_phrase() {
        let compact = RecoveryKey::generate_bip39_chinese_24_compact();
        assert_eq!(compact.chars().count(), BIP39_WORD_COUNT);
        assert!(!compact.contains(' '));
        RecoveryKey::validate_bip39_chinese_24(&compact).expect("连写生成器输出必须合法");
    }

    /// 改一个字必须被校验和拒绝。
    ///
    /// # 与 `english_rejects_one_wrong_word` 是同一个 bug
    ///
    /// 原版每次用 `generate_bip39_chinese_24()` 生成**随机**短语，改第一个汉字，
    /// 然后断言被拒。两者走的是**同一个** 8 位校验和
    /// （`verify_bip39_checksum`，即 `sha256(熵)[0]`），所以有同样的不确定性：
    /// 改完熵位后哈希首字节碰巧仍吻合的概率约 1/256。
    /// **实测存活率 3/256 = 1.17%**（普查固定熵种子 0..256，存活的是 11、249、253）。
    ///
    /// # 修法
    ///
    /// 同英文那条：固定熵经私有的 `entropy_to_indices` + `indices_to_words`
    /// 构造短语（只换词表为 `CHINESE_WORDS`），断言改成统计形式。
    /// 固定输入 → 固定结果 → 测试确定。
    ///
    /// # 为什么这条确实测到了校验和（值得核实）
    ///
    /// 中文词表与英文不同，所以「改一个字」未必落在校验和路径上：
    /// 若词表里有多字符词，改首字符可能产出一个**不存在的词**，
    /// 拒绝就会发生在「查词表」阶段而不是校验和阶段 —— 测试因错误的原因而通过。
    ///
    /// 已用脚本核实：**2048 个简体中文词全部是单字符**（词长分布 `{1: 2048}`）。
    /// 所以改一个汉字必然换成另一个**合法**词（`"的"` 与 `"一"` 都在词表里），
    /// 拒绝只可能来自校验和。
    ///
    /// # 下界怎么来的
    ///
    /// 普查 256 个固定种子：存活 3 个 → 被拒 253。理论期望存活 256 × 1/256 = 1，
    /// 观测到 3 属泊松噪声范围。
    ///
    /// 下界取 **248**（即最多容忍 8 个存活），留 5 个余量。
    /// 它仍有真正的判别力：若校验和被削弱到 4 位，存活率会升到约 16/256，
    /// 被拒数约 240 < 248 → **红**；若校验和彻底失效（全部放行），被拒数是 0 → **红**。
    #[test]
    fn chinese_rejects_one_wrong_char() {
        const SEED_COUNT: u16 = 256;
        const MIN_REJECTED: u16 = 248;

        let mut rejected = 0u16;
        let mut survivors: Vec<u16> = Vec::new();

        for seed in 0..SEED_COUNT {
            let entropy = [seed as u8; ENTROPY_BYTES];

            // 先证明构造出来的短语本身合法 —— 否则「被拒」可能只是因为
            // 短语根本不合法，测试就成了空洞的。
            let indices = RecoveryKey::entropy_to_indices(&entropy);
            let phrase = RecoveryKey::indices_to_words(&indices, &CHINESE_WORDS);
            RecoveryKey::validate_bip39_chinese_24(&phrase)
                .unwrap_or_else(|e| panic!("固定熵种子 {seed} 构造出的中文救灾码必须合法: {e}"));

            let mut chars: Vec<char> = phrase.chars().collect();

            // 只改第一个**汉字**，保留原有的空格分隔结构。
            // 若把分隔符也一并吃掉，字符数会变成 46，校验会在"字数不符"这一步
            // 就返回，根本走不到校验和逻辑 —— 测试会因为错误的原因而通过。
            let target = chars
                .iter()
                .position(|c| !c.is_whitespace())
                .expect("构造出的救灾码至少应有一个非空白字符");

            let first = CHINESE_WORDS[0].chars().next().unwrap();
            let alt = CHINESE_WORDS[1].chars().next().unwrap();
            chars[target] = if chars[target] == first { alt } else { first };

            let joined: String = chars.into_iter().collect();

            // 前置条件：改动后仍应是 24 字，否则测的是字数校验而非校验和。
            assert_eq!(
                joined.chars().filter(|c| !c.is_whitespace()).count(),
                BIP39_WORD_COUNT,
                "前置条件：种子 {seed} 改动后仍应是 24 字"
            );

            if RecoveryKey::validate_bip39_chinese_24(&joined).is_err() {
                rejected += 1;
            } else {
                survivors.push(seed);
            }
        }

        assert!(
            rejected >= MIN_REJECTED,
            "改一个字必须被校验和拒绝：{SEED_COUNT} 个固定种子里只有 {rejected} 个被拒\
             （下界 {MIN_REJECTED}）。存活的种子: {survivors:?}"
        );
    }

    #[test]
    fn chinese_rejects_wrong_char_count() {
        let phrase = RecoveryKey::generate_bip39_chinese_24();
        let one_short: String = phrase.chars().take(23).collect();
        assert!(RecoveryKey::validate_bip39_chinese_24(&one_short).is_err());

        let one_extra = format!("{}的", phrase);
        assert!(RecoveryKey::validate_bip39_chinese_24(&one_extra).is_err());
    }

    #[test]
    fn filevault_key_has_expected_shape() {
        let key = RecoveryKey::generate_filevault_key();
        assert_eq!(key.len(), FILEVAULT_CHAR_COUNT + 5); // 24 字符 + 5 个分隔符
        assert_eq!(key.matches('-').count(), 5);
        assert_eq!(key.split('-').count(), 6);
        for group in key.split('-') {
            assert_eq!(group.chars().count(), FILEVAULT_GROUP_SIZE);
        }
        RecoveryKey::validate_filevault_key(&key).expect("生成的救灾码必须自校验通过");
    }

    #[test]
    fn filevault_is_case_insensitive_and_tolerates_separators() {
        let key = RecoveryKey::generate_filevault_key();
        RecoveryKey::validate_filevault_key(&key.to_uppercase()).expect("大写必须通过");
        RecoveryKey::validate_filevault_key(&key.replace('-', "")).expect("无分隔符必须通过");
    }

    #[test]
    fn filevault_checksum_catches_single_typo() {
        let key = RecoveryKey::generate_filevault_key().replace('-', "");
        let mut chars: Vec<char> = key.chars().collect();

        let first = chars[0];
        chars[0] = if first == 'A' { 'B' } else { 'A' };

        let mutated: String = chars.into_iter().collect();
        assert!(
            RecoveryKey::validate_filevault_key(&mutated).is_err(),
            "单字手误必须被加权校验捕获"
        );
    }

    #[test]
    fn filevault_rejects_wrong_length() {
        assert!(RecoveryKey::validate_filevault_key("ABCD-1234").is_err());
        let key = RecoveryKey::generate_filevault_key().replace('-', "");
        assert!(RecoveryKey::validate_filevault_key(&key[..23]).is_err());
    }

    #[test]
    fn filevault_rejects_non_crockford_chars() {
        // U 被 Crockford 字符集排除。
        let bogus = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".replace('A', "U");
        assert!(RecoveryKey::validate_filevault_key(&bogus).is_err());
    }

    #[test]
    fn normalize_collapses_whitespace_and_lowercases() {
        assert_eq!(
            RecoveryKey::normalize("  Abandon   ABILITY\table \n"),
            "abandon ability able"
        );
    }

    #[test]
    fn entropy_to_indices_is_deterministic() {
        let entropy = [0x42u8; ENTROPY_BYTES];
        assert_eq!(
            RecoveryKey::entropy_to_indices(&entropy),
            RecoveryKey::entropy_to_indices(&entropy),
            "相同熵必须产生相同索引"
        );
    }

    #[test]
    fn different_entropy_gives_different_indices() {
        let a = RecoveryKey::entropy_to_indices(&[0x00u8; ENTROPY_BYTES]);
        let b = RecoveryKey::entropy_to_indices(&[0x01u8; ENTROPY_BYTES]);
        assert_ne!(a, b);
    }
}
