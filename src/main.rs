use std::fmt;
use std::path;

use aes_128::decrypt_block;
use base64::prelude::*;
use clap::{Parser, ValueEnum};

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// operation mode
    #[arg(long, short, default_value_t=Mode::default())]
    mode: Mode,

    /// hex encoded key, 128 bit
    #[arg(short = 'k', long)]
    key: String,

    /// file path
    #[arg(short = 'f', long)]
    file: path::PathBuf,
}

#[derive(Clone, Default, Debug, ValueEnum)]
enum Mode {
    #[default]
    Enc,
    Dec,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let repr = match self {
            Self::Enc => "enc",
            Self::Dec => "dec",
        };
        write!(f, "{}", repr)
    }
}

fn main() {
    let cli = Cli::parse();
    let key = hex::decode(cli.key).unwrap();
    match cli.mode {
        Mode::Enc => {
            let mut file_bytes = std::fs::read(cli.file).unwrap();
            let ciphertext = cipher(&mut file_bytes, &key.try_into().unwrap());
            println!("{}", BASE64_STANDARD.encode(&ciphertext));
        }
        Mode::Dec => {
            let file_str = std::fs::read_to_string(cli.file).unwrap();
            let trimmed = file_str.trim();
            let file_bytes = BASE64_STANDARD.decode(trimmed).unwrap();
            let plaintext = inv_cipher(&file_bytes, &key.try_into().unwrap());
            let repr = String::from_utf8_lossy(&plaintext);
            println!("{}", repr);
        }
    }
}

fn cipher(plaintext: &mut Vec<u8>, key: &[u8; 16]) -> Vec<u8> {
    padding(plaintext);
    let mut ciphertext = Vec::new();
    let round_keys = aes_128::expand_round_keys(key);
    let mut block: [u8; 16] = [0; 16];
    for c in (0..plaintext.len()).step_by(16) {
        block.copy_from_slice(&plaintext[c..c + 16]);
        aes_128::encrypt_block(&mut block, &round_keys);
        ciphertext.extend_from_slice(&block);
    }
    ciphertext
}

fn inv_cipher(ciphertext: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    let round_keys = aes_128::expand_round_keys(key);
    let mut block: [u8; 16] = [0; 16];
    for c in (0..ciphertext.len()).step_by(16) {
        block.copy_from_slice(&ciphertext[c..c + 16]);
        decrypt_block(&mut block, &round_keys);
        plaintext.extend_from_slice(&block);
    }
    rm_padding(&mut plaintext);
    plaintext
}

fn padding(input: &mut Vec<u8>) {
    let len = input.len();
    let pad_len = 16 - len % 16;
    for _ in 0..pad_len {
        input.push(pad_len as u8);
    }
}

fn rm_padding(input: &mut Vec<u8>) {
    let pad_val = input[input.len() - 1];
    let act_len = input.len() - pad_val as usize;
    unsafe { input.set_len(act_len) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cipher() {
        let input = "Hello, world!";
        let key = "000102030405060708090a0b0c0d0e0f";
        let mut input_byte_vec: Vec<u8> = input.as_bytes().to_vec();
        let key_bytes = hex::decode(&key).unwrap();
        let mut key_arr = [0u8; 16];
        key_arr.copy_from_slice(&key_bytes);
        let ciphertext = cipher(&mut input_byte_vec, &key_arr);
        assert_eq!(
            BASE64_STANDARD.encode(&ciphertext),
            "Xy00oD8cj2TZkbq6AzDO3A=="
        );
    }

    #[test]
    fn test_inv_cipher() {
        let ciphertext = "Xy00oD8cj2TZkbq6AzDO3A==";
        let ct_bytes = ciphertext.as_bytes().to_vec();
        let ct_dec = BASE64_STANDARD.decode(ct_bytes).unwrap();
        let key = "000102030405060708090a0b0c0d0e0f";
        let key_dec = hex::decode(&key).unwrap();
        let plaintext = inv_cipher(&ct_dec, &key_dec.try_into().unwrap());
        let st = String::from_utf8_lossy(&plaintext);
        assert_eq!(st, "Hello, world!");
    }
}
