const jwt = require('jsonwebtoken');
const { createCipheriv, createHash } = require('crypto');
const token = jwt.sign(payload, secret, { algorithm: 'none' });
const old = jwt.sign(payload, secret, { algorithm: 'HS256' });
const des = createCipheriv('des-ede3-cbc', key, iv);
const sha1 = createHash('sha1');
