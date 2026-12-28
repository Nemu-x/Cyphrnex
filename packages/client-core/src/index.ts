import init from '../generated/cyphrnex_client.js';

export {
  drawQrCode,
  generatePassphrase,
  generatePassword,
  Import,
  Invitation,
  openWithPasskey,
  otpLinks,
  passwordStrength,
  readQrCodes,
  Recovery,
  Registration,
  SignIn,
  Vault,
} from '../generated/cyphrnex_client.js';

/** Must resolve before any other export is used. Repeated calls are cheap. */
export async function loadClientCore(): Promise<void> {
  await init();
}
