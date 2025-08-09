use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{Oaep, Pss, RsaPrivateKey, RsaPublicKey};
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use std::fs;
use std::path::PathBuf;
use rand::rngs::OsRng;

// base64 0.22 推奨API
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

#[derive(Parser)]
#[command(name = "pubKey", about = "Minimal RSA demo (gen/encrypt/decrypt/sign/verify + file)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 2048bit鍵を生成 (PKCS#8 PEM)
    #[command(name = "gen")] // CLI名は "gen" のまま
    Keygen {
        #[arg(default_value = "private.pem")]
        private_out: PathBuf,
        #[arg(default_value = "public.pem")]
        public_out: PathBuf,
    },

    /// 公開鍵で暗号化（入力はプレーンテキスト）
    Encrypt {
        #[arg(default_value = "public.pem")]
        pubkey: PathBuf,
        plaintext: String,
    },

    /// 秘密鍵で復号（入力はBase64暗号文）
    Decrypt {
        #[arg(default_value = "private.pem")]
        privkey: PathBuf,
        ciphertext_b64: String,
    },

    /// 秘密鍵で署名（PSS, 入力はメッセージ文字列）
    Sign {
        #[arg(default_value = "private.pem")]
        privkey: PathBuf,
        message: String,
    },

    /// 公開鍵で検証（PSS, 入力はメッセージ/署名Base64）
    Verify {
        #[arg(default_value = "public.pem")]
        pubkey: PathBuf,
        message: String,
        signature_b64: String,
    },
    EncryptFile {
        /// 入力ファイル（平文）← 必須の位置引数を先に
        input: PathBuf,
        /// 公開鍵（省略時は public.pem）← こちらは任意の位置引数
        #[arg(default_value = "public.pem")]
        pubkey: PathBuf,
        /// 出力ファイル（省略時は <入力>.rsa）
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// 純RSAで暗号化された .rsa を秘密鍵で復号。<入力>.dec に出力
    DecryptFile {
        /// 入力ファイル（.rsa）
        input: PathBuf,
        /// 秘密鍵（省略時は private.pem）
        #[arg(default_value = "private.pem")]
        privkey: PathBuf,
        /// 出力ファイル（省略時は <入力>.dec）
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { private_out, public_out } => keygen(private_out, public_out)?,
        Cmd::Encrypt { pubkey, plaintext } => encrypt(pubkey, &plaintext)?,
        Cmd::Decrypt { privkey, ciphertext_b64 } => decrypt(privkey, &ciphertext_b64)?,
        Cmd::Sign { privkey, message } => sign(privkey, &message)?,
        Cmd::Verify { pubkey, message, signature_b64 } => verify(pubkey, &message, &signature_b64)?,
        Cmd::EncryptFile { pubkey, input, out } => encrypt_file_pure_rsa(pubkey, input, out)?,
        Cmd::DecryptFile { privkey, input, out } => decrypt_file_pure_rsa(privkey, input, out)?,
    }
    Ok(())
}

/* ---------------- 基本機能 ---------------- */

fn keygen(private_out: PathBuf, public_out: PathBuf) -> Result<()> {
    let mut rng = OsRng;
    let privkey = RsaPrivateKey::new(&mut rng, 2048).context("keygen failed")?;
    let pubkey = RsaPublicKey::from(&privkey);

    // PEM (PKCS#8)
    let priv_pem = privkey.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let pub_pem = pubkey.to_public_key_pem(LineEnding::LF)?;

    fs::write(&private_out, priv_pem)?;
    fs::write(&public_out, pub_pem)?;

    println!("Wrote {} and {}", private_out.display(), public_out.display());
    Ok(())
}

fn encrypt(pubkey_path: PathBuf, plaintext: &str) -> Result<()> {
    let pub_pem = fs::read_to_string(pubkey_path)?;
    let pubkey = RsaPublicKey::from_public_key_pem(&pub_pem)?;
    let mut rng = OsRng;
    let padding = Oaep::new::<Sha256>();

    let ct = pubkey.encrypt(&mut rng, padding, plaintext.as_bytes())?;
    println!("{}", B64.encode(ct));
    Ok(())
}

fn decrypt(privkey_path: PathBuf, ciphertext_b64: &str) -> Result<()> {
    let priv_pem = fs::read_to_string(privkey_path)?;
    let privkey = RsaPrivateKey::from_pkcs8_pem(&priv_pem)?;
    let padding = Oaep::new::<Sha256>();

    let ct = B64.decode(ciphertext_b64)?;
    let pt = privkey.decrypt(padding, &ct)?;
    println!("{}", String::from_utf8_lossy(&pt));
    Ok(())
}

fn sign(privkey_path: PathBuf, message: &str) -> Result<()> {
    let priv_pem = fs::read_to_string(privkey_path)?;
    let privkey = RsaPrivateKey::from_pkcs8_pem(&priv_pem)?;
    let pss = Pss::new::<Sha256>();

    // rsa 0.9.x では RNG 引数なし
    let sig = privkey.sign(pss, message.as_bytes())?;
    println!("{}", B64.encode(sig));
    Ok(())
}

fn verify(pubkey_path: PathBuf, message: &str, signature_b64: &str) -> Result<()> {
    let pub_pem = fs::read_to_string(pubkey_path)?;
    let pubkey = RsaPublicKey::from_public_key_pem(&pub_pem)?;
    let pss = Pss::new::<Sha256>();

    let sig = B64.decode(signature_b64)?;
    pubkey.verify(pss, message.as_bytes(), &sig)?;
    println!("OK");
    Ok(())
}

/* ---------------- 純RSA: ファイル暗号化/復号 ---------------- */

fn encrypt_file_pure_rsa(pubkey_path: PathBuf, input_path: PathBuf, out: Option<PathBuf>) -> Result<()> {
    // 出力は拡張子を置換せず末尾に .rsa を付与
    let out_path = out.unwrap_or_else(|| {
        PathBuf::from(format!("{}.rsa", input_path.as_os_str().to_string_lossy()))
    });

    // 公開鍵
    let pub_pem = fs::read_to_string(pubkey_path)?;
    let pubkey = RsaPublicKey::from_public_key_pem(&pub_pem)?;

    // 平文データ
    let pt = fs::read(&input_path)?;
    let k = pubkey.size();        // モジュラス長（バイト）
    let h = 32usize;              // SHA-256 のハッシュ長
    let max_len = k.saturating_sub(2 * h + 2);

    if pt.len() > max_len {
        anyhow::bail!(
            "入力が大きすぎます（{} バイト > 上限 {} バイト）。鍵: {}bit, OAEP(SHA-256)",
            pt.len(),
            max_len,
            k * 8
        );
    }

    let mut rng = OsRng;
    let oaep = Oaep::new::<Sha256>();
    let ct = pubkey.encrypt(&mut rng, oaep, &pt)
        .context("RSA-OAEP encrypt failed")?;

    fs::write(&out_path, ct)?;
    println!("Encrypted -> {}", out_path.display());
    Ok(())
}

fn decrypt_file_pure_rsa(privkey_path: PathBuf, input_path: PathBuf, out: Option<PathBuf>) -> Result<()> {
    // 既定は <入力>.dec
    let out_path = out.unwrap_or_else(|| {
        PathBuf::from(format!("{}.dec", input_path.as_os_str().to_string_lossy()))
    });

    let ct = fs::read(&input_path)?;

    // 秘密鍵
    let priv_pem = fs::read_to_string(privkey_path)?;
    let privkey = RsaPrivateKey::from_pkcs8_pem(&priv_pem)?;

    let oaep = Oaep::new::<Sha256>();
    let pt = privkey.decrypt(oaep, &ct)
        .context("RSA-OAEP decrypt failed")?;

    fs::write(&out_path, pt)?;
    println!("Decrypted -> {}", out_path.display());
    Ok(())
}
