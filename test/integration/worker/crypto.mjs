export async function checkWebCrypto() {
  const { subtle } = globalThis.crypto;
  const message = new Uint8Array([1]);
  const changedMessage = new Uint8Array([2]);

  async function checkSignature(algorithm, publicKey, signature, expectedBytes) {
    if (signature.byteLength !== expectedBytes) {
      throw new Error(`Unexpected ${algorithm.name} signature size`);
    }
    if ((await subtle.verify(algorithm, publicKey, signature, message)) !== true) {
      throw new Error(`${algorithm.name} rejected a valid signature`);
    }
    if ((await subtle.verify(algorithm, publicKey, signature, changedMessage)) !== false) {
      throw new Error(`${algorithm.name} accepted a changed message`);
    }
  }

  for (const [name, expectedBytes] of [["ML-DSA-44", 2420], ["ML-DSA-65", 3309]]) {
    const pair = await subtle.generateKey(name, false, ["sign", "verify"]);
    const { alg, kty, pub, priv } = await subtle.exportKey("jwk", pair.publicKey);
    if (alg !== name || kty !== "AKP" || priv !== undefined) {
      throw new Error(`Unexpected ${name} public JWK`);
    }
    const key = await subtle.importKey("jwk", { alg, kty, pub }, name, false, ["verify"]);
    // An omitted ML-DSA context must match an explicit empty context only.
    const signature = await subtle.sign(name, pair.privateKey, message);
    await checkSignature({ name, context: new Uint8Array() }, key, signature, expectedBytes);
    const otherContext = { name, context: new Uint8Array([1]) };
    if ((await subtle.verify(otherContext, key, signature, message)) !== false) {
      throw new Error(`${name} accepted a changed context`);
    }
  }

  const curve = { name: "ECDSA", namedCurve: "P-256" };
  const pair = await subtle.generateKey(curve, false, ["sign", "verify"]);
  const raw = await subtle.exportKey("raw", pair.publicKey);
  if (raw.byteLength !== 65 || new Uint8Array(raw)[0] !== 0x04) {
    throw new Error("Expected an uncompressed P-256 point");
  }
  const key = await subtle.importKey("raw", raw, curve, false, ["verify"]);
  // Web Crypto returns the ES256 signature as raw R || S.
  const es256 = { name: "ECDSA", hash: "SHA-256" };
  const signature = await subtle.sign(es256, pair.privateKey, message);
  await checkSignature(es256, key, signature, 64);
  return true;
}
