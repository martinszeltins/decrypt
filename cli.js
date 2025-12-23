#!/usr/bin/env node

import fs from 'fs';
import { decryptText, decryptFile } from './index.js';

// Help message
function showHelp() {
    console.log('Usage:');
    console.log("  Decrypt text: $ npx decrypt 'Encrypted text here'");
    console.log('  Decrypt file: $ npx decrypt encrypted_text.txt.enc');
}

// Main execution
const arg = process.argv[2];

if (!arg || arg === '--help' || arg === '-h') {
    showHelp();
    process.exit(arg ? 0 : 1);
}

// Check if input is a file or base64 text
if (fs.existsSync(arg)) {
    decryptFile(arg);
} else {
    decryptText(arg);
}
