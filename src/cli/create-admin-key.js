import crypto from 'node:crypto';

const secret = crypto.randomBytes(36).toString('base64url');
console.log(secret);
