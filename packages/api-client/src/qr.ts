import { loadClientCore, otpLinks, readQrCodes } from '@cyphrnex/client-core';
import { CodedError } from './errors.ts';

/** Larger images are scaled down: decoding time grows with the number of pixels. */
const MAX_SIDE = 4000;
/** Enough for a code that fills a good part of the picture, and fast enough for phones. */
const MAX_CAMERA_SIDE = 1000;
const CAMERA_INTERVAL_MS = 250;

/** Only these contain authenticator keys. The second form is an export of several. */
function isOtpCode(text: string): boolean {
  return /^otpauth(-migration)?:/i.test(text);
}

/**
 * Returns the texts of all QR codes with authenticator keys in a picture. The picture never
 * leaves the device.
 */
export async function readOtpImage(image: Blob): Promise<string[]> {
  const bitmap = await createImageBitmap(image).catch(() => {
    throw new CodedError('noQrCode');
  });
  try {
    await loadClientCore();
    const longSide = Math.max(bitmap.width, bitmap.height);
    const fitting = Math.min(1, MAX_SIDE / longSide);
    // Enlarging helps with small codes, for example in a scaled-down window.
    const texts = new Set(
      [fitting, 2]
        .filter((scale) => longSide * scale <= MAX_SIDE)
        .flatMap((scale) => decode(bitmap, bitmap.width, bitmap.height, scale)),
    );
    if (texts.size === 0) throw new CodedError('noQrCode');
    const codes = [...texts].filter(isOtpCode);
    if (codes.length === 0) throw new CodedError('noOtpInQrCode');
    return codes;
  } finally {
    bitmap.close();
  }
}

export interface OtpCodes {
  /** One `otpauth://` link for each authenticator. */
  links: string[];
  /** Number of entries that no code can be computed for, for example those with a counter. */
  unusable: number;
}

/** Splits exports of several authenticators. */
export async function splitOtpCodes(texts: string[]): Promise<OtpCodes> {
  // Unchanged, so that saving it explains what is wrong with it.
  if (texts.length === 1 && /^otpauth:/i.test(texts[0] ?? '')) {
    return { links: texts, unusable: 0 };
  }
  await loadClientCore();
  const codes = JSON.parse(otpLinks(JSON.stringify(texts))) as OtpCodes;
  if (codes.links.length === 0) throw new CodedError('noOtpInQrCode');
  return codes;
}

/**
 * Looks for authenticator codes in the picture of the camera until the returned function
 * is called. No picture is stored or sent.
 */
export async function scanOtpCodes(
  video: HTMLVideoElement,
  onCodes: (texts: string[]) => void,
): Promise<() => void> {
  // Browsers offer cameras only at https:// addresses and localhost.
  const devices = navigator.mediaDevices as MediaDevices | undefined;
  if (!devices) throw new CodedError('cameraUnavailable');
  const stream = await devices
    .getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1280 } }, audio: false })
    .catch(() => {
      throw new CodedError('cameraUnavailable');
    });
  let timer: ReturnType<typeof setInterval> | undefined = undefined;
  const stop = () => {
    clearInterval(timer);
    for (const track of stream.getTracks()) track.stop();
    video.srcObject = null;
  };
  try {
    video.srcObject = stream;
    await video.play();
    await loadClientCore();
  } catch {
    stop();
    throw new CodedError('cameraUnavailable');
  }
  timer = setInterval(() => {
    const { videoWidth, videoHeight } = video;
    if (videoWidth === 0) return;
    const scale = Math.min(1, MAX_CAMERA_SIDE / Math.max(videoWidth, videoHeight));
    const codes = decode(video, videoWidth, videoHeight, scale).filter(isOtpCode);
    if (codes.length > 0) onCodes(codes);
  }, CAMERA_INTERVAL_MS);
  return stop;
}

function decode(
  image: ImageBitmap | HTMLVideoElement,
  fullWidth: number,
  fullHeight: number,
  scale: number,
): string[] {
  const width = Math.max(1, Math.floor(fullWidth * scale));
  const height = Math.max(1, Math.floor(fullHeight * scale));
  const context = new OffscreenCanvas(width, height).getContext('2d', { willReadFrequently: true });
  if (!context) throw new CodedError('internal');
  // Transparent pictures would otherwise turn black.
  context.fillStyle = 'white';
  context.fillRect(0, 0, width, height);
  context.drawImage(image, 0, 0, width, height);
  const { data } = context.getImageData(0, 0, width, height);
  const brightness = new Uint8Array(width * height);
  for (let pixel = 0; pixel < brightness.length; pixel++) {
    const at = pixel * 4;
    const [red = 0, green = 0, blue = 0] = [data[at], data[at + 1], data[at + 2]];
    brightness[pixel] = (red * 299 + green * 587 + blue * 114) / 1000;
  }
  return readQrCodes(brightness, width);
}
