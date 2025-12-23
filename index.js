import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import argon2 from 'argon2';

const ALGORITHM = 'aes-256-gcm';
const SALT_LENGTH = 16;
const KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

// Function to get password from user
function getPassword() {
    return new Promise((resolve) => {
        const stdin = process.stdin;
        
        stdin.resume();
        stdin.setEncoding('utf8');

        let password = '';
        process.stdout.write('enter aes-256-gcm decryption password: ');

        if (stdin.isTTY) {
            // TTY mode - hide password input and read character by character
            stdin.setRawMode(true);
            
            const onData = (char) => {
                const charStr = char.toString('utf8');
                
                if (charStr === '\n' || charStr === '\r' || charStr === '\u0004') {
                    stdin.setRawMode(false);
                    stdin.removeListener('data', onData);
                    stdin.pause();
                    process.stdout.write('\n');
                    resolve(password);
                } else if (charStr === '\u0003') {
                    // Ctrl+C
                    process.exit(1);
                } else if (charStr === '\u007f' || charStr === '\b') {
                    // Backspace
                    if (password.length > 0) {
                        password = password.slice(0, -1);
                    }
                } else {
                    password += charStr;
                }
            };
            
            stdin.on('data', onData);
        } else {
            // Non-TTY mode - read entire line (for piped input)
            const onData = (data) => {
                password += data;
                if (password.includes('\n')) {
                    password = password.split('\n')[0];
                    stdin.removeListener('data', onData);
                    stdin.pause();
                    resolve(password);
                }
            };
            
            stdin.on('data', onData);
        }
    });
}

// Derive key from password using Argon2id (memory-hard, GPU-resistant)
async function deriveKey(password, salt) {
    const hash = await argon2.hash(password, {
        type: argon2.argon2id,
        salt: salt,
        saltLength: SALT_LENGTH,
        hashLength: KEY_LENGTH,
        timeCost: 3,        // iterations
        memoryCost: 65536,  // 64 MB (memory-hard)
        parallelism: 4,     // threads
        raw: true           // return raw bytes, not encoded
    });
    return hash;
}

// Function to decrypt base64 text
async function decryptText(encryptedBase64) {
    try {
        const password = await getPassword();
        const encryptedBuffer = Buffer.from(encryptedBase64, 'base64');

        // Parse format: aadLength(2) + salt(16) + nonce(12) + authTag(16) + aad + encrypted data
        const minHeaderLength = 2 + SALT_LENGTH + NONCE_LENGTH + AUTH_TAG_LENGTH;
        if (encryptedBuffer.length < minHeaderLength) {
            throw new Error('Invalid encrypted data format');
        }

        const aadLength = encryptedBuffer.readUInt16BE(0);
        const salt = encryptedBuffer.slice(2, 2 + SALT_LENGTH);
        const nonce = encryptedBuffer.slice(2 + SALT_LENGTH, 2 + SALT_LENGTH + NONCE_LENGTH);
        const authTag = encryptedBuffer.slice(2 + SALT_LENGTH + NONCE_LENGTH, minHeaderLength);
        const aad = encryptedBuffer.slice(minHeaderLength, minHeaderLength + aadLength);
        const encryptedData = encryptedBuffer.slice(minHeaderLength + aadLength);

        const key = await deriveKey(password, salt);
        const decipher = crypto.createDecipheriv(ALGORITHM, key, nonce);
        decipher.setAAD(aad);  // Verify AAD
        decipher.setAuthTag(authTag);

        const decrypted = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
        console.log(decrypted.toString('utf8'));
    } catch (error) {
        console.error('Decryption failed:', error.message);
        process.exit(1);
    }
}

// Function to decrypt a file and output the path of the decrypted file
async function decryptFile(inputFile) {
    try {
        const password = await getPassword();
        
        let outputFile;
        if (inputFile.endsWith('.enc')) {
            outputFile = inputFile.slice(0, -4) + '.dec';
        } else {
            outputFile = inputFile + '.dec';
        }

        const inputData = fs.readFileSync(inputFile);

        // Parse format: aadLength(2) + salt(16) + nonce(12) + authTag(16) + aad + encrypted data
        const minHeaderLength = 2 + SALT_LENGTH + NONCE_LENGTH + AUTH_TAG_LENGTH;
        if (inputData.length < minHeaderLength) {
            throw new Error('Invalid encrypted file format');
        }

        const aadLength = inputData.readUInt16BE(0);
        const salt = inputData.slice(2, 2 + SALT_LENGTH);
        const nonce = inputData.slice(2 + SALT_LENGTH, 2 + SALT_LENGTH + NONCE_LENGTH);
        const authTag = inputData.slice(2 + SALT_LENGTH + NONCE_LENGTH, minHeaderLength);
        const aad = inputData.slice(minHeaderLength, minHeaderLength + aadLength);
        const encryptedData = inputData.slice(minHeaderLength + aadLength);

        const key = await deriveKey(password, salt);
        const decipher = crypto.createDecipheriv(ALGORITHM, key, nonce);
        decipher.setAAD(aad);  // Verify AAD
        decipher.setAuthTag(authTag);

        const decrypted = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
        fs.writeFileSync(outputFile, decrypted);

        console.log(`Here is your decrypted file: ${path.resolve(outputFile)}`);
        console.log('');
    } catch (error) {
        console.error('Decryption failed:', error.message);
        process.exit(1);
    }
}

export { decryptText, decryptFile };
