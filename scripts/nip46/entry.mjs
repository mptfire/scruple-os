import { generateSecretKey, getPublicKey } from "nostr-tools/pure";
import {
  BunkerSigner,
  createNostrConnectURI,
  parseBunkerInput,
} from "nostr-tools/nip46";
import QRCode from "qrcode";

const HANDSHAKE_TIMEOUT_MS = 120000;

async function makeConnectQr(relays, appName = "ScrupleOS") {
  const clientSk = generateSecretKey();
  const clientPubkey = getPublicKey(clientSk);
  const secretBytes = new Uint8Array(8);
  crypto.getRandomValues(secretBytes);
  const secret = Array.from(secretBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  const uri = createNostrConnectURI({
    clientPubkey,
    relays,
    secret,
    perms: ["sign_event:27235"],
    name: appName,
    url: window.location.origin,
  });
  const qrDataUrl = await QRCode.toDataURL(uri, { width: 220, margin: 2 });
  return { uri, qrDataUrl, clientSk };
}

async function signWithNostrConnect(uri, clientSk, buildUnsignedEventFn, isCancelled = () => false) {
  const signer = await BunkerSigner.fromURI(clientSk, uri, {}, HANDSHAKE_TIMEOUT_MS);
  try {
    if (isCancelled()) throw new Error("Login attempt cancelled");
    const unsigned = await buildUnsignedEventFn();
    if (isCancelled()) throw new Error("Login attempt cancelled");
    const signed = await signer.signEvent(unsigned);
    if (isCancelled()) throw new Error("Login attempt cancelled");
    return signed;
  } finally {
    void signer.close();
  }
}

async function signWithBunker(bunkerInput, buildUnsignedEventFn, isCancelled = () => false) {
  const clean = (bunkerInput || "").trim();
  if (!clean) throw new Error("Enter a bunker:// URI or NIP-05 signer address");
  if (clean.toLowerCase().startsWith("nsec1")) {
    throw new Error("Never paste private nsec keys; use a bunker:// URI or NIP-07 extension");
  }
  const pointer = await parseBunkerInput(clean);
  if (!pointer) throw new Error("Invalid bunker:// URI or NIP-05 signer address");

  const signer = BunkerSigner.fromBunker(generateSecretKey(), pointer);
  try {
    await signer.connect();
    if (isCancelled()) throw new Error("Login attempt cancelled");
    const unsigned = await buildUnsignedEventFn();
    if (isCancelled()) throw new Error("Login attempt cancelled");
    const signed = await signer.signEvent(unsigned);
    if (isCancelled()) throw new Error("Login attempt cancelled");
    return signed;
  } finally {
    void signer.close();
  }
}

window.ScrupleNIP46 = {
  makeConnectQr,
  signWithNostrConnect,
  signWithBunker,
};
