import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const ALGORITHM = 'aes-256-cbc';
const KEY_LENGTH = 32;
const IV_LENGTH = 16;
const PBKDF2_ITERATIONS = 10000;

// Function to get password from user
function getPassword() {
    return new Promise((resolve) => {
        const stdin = process.stdin;
        
        stdin.resume();
        stdin.setEncoding('utf8');

        let password = '';
        process.stdout.write('enter aes-256-cbc decryption password: ');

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

// Derive key and IV from password using PBKDF2 (matching OpenSSL's behavior)
function deriveKeyAndIV(password, salt) {
    const key = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH + IV_LENGTH, 'sha256');
    return {
        key: key.slice(0, KEY_LENGTH),
        iv: key.slice(KEY_LENGTH, KEY_LENGTH + IV_LENGTH)
    };
}

// Function to decrypt base64 text
async function decryptText(encryptedBase64) {
    try {
        const password = await getPassword();
        const encryptedBuffer = Buffer.from(encryptedBase64, 'base64');

        // Check for "Salted__" header
        const saltedPrefix = encryptedBuffer.slice(0, 8).toString('utf8');
        if (saltedPrefix !== 'Salted__') {
            throw new Error('Invalid encrypted data format');
        }

        const salt = encryptedBuffer.slice(8, 16);
        const encryptedData = encryptedBuffer.slice(16);

        const { key, iv } = deriveKeyAndIV(password, salt);
        const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);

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

        // Check for "Salted__" header
        const saltedPrefix = inputData.slice(0, 8).toString('utf8');
        if (saltedPrefix !== 'Salted__') {
            throw new Error('Invalid encrypted file format');
        }

        const salt = inputData.slice(8, 16);
        const encryptedData = inputData.slice(16);

        const { key, iv } = deriveKeyAndIV(password, salt);
        const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);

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
