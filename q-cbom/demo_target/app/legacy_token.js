// Legacy JS crypto demo (scanned via regex rules)
const crypto = require("crypto");

function signJwtPayload(data, privateKey) {
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(data);
  return signer.sign(privateKey, "base64");
}

function deriveSharedSecret(peerPublicKey) {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

function encryptCookie(key, iv, text) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
}

module.exports = { signJwtPayload, deriveSharedSecret, encryptCookie };
