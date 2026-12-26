import { loadClientCore, readQrCode } from '@cyphrnex/client-core';
import { CodedError } from './errors.ts';

/** Larger images are scaled down: decoding time grows with the number of pixels. */
const MAX_SIDE = 4000;

/** Returns the `otpauth://` link in a picture. The picture never leaves the device. */
export async function readOtpImage(image: Blob): Promise<string> {
  const bitmap = await createImageBitmap(image).catch(() => {
    throw new CodedError('noQrCode');
  });
  try {
    await loadClientCore();
    const longSide = Math.max(bitmap.width, bitmap.height);
    const fitting = Math.min(1, MAX_SIDE / longSide);
    // Enlarging helps with small codes, for example in a scaled-down window.
    const text = [fitting, 2]
      .filter((scale) => longSide * scale <= MAX_SIDE)
      .reduce<string | undefined>((found, scale) => found ?? decode(bitmap, scale), undefined);
    if (text === undefined) throw new CodedError('noQrCode');
    if (!/^otpauth:/i.test(text)) throw new CodedError('noOtpInQrCode');
    return text;
  } finally {
    bitmap.close();
  }
}

function decode(bitmap: ImageBitmap, scale: number): string | undefined {
  const width = Math.max(1, Math.floor(bitmap.width * scale));
  const height = Math.max(1, Math.floor(bitmap.height * scale));
  const context = new OffscreenCanvas(width, height).getContext('2d', { willReadFrequently: true });
  if (!context) throw new CodedError('internal');
  // Transparent pictures would otherwise turn black.
  context.fillStyle = 'white';
  context.fillRect(0, 0, width, height);
  context.drawImage(bitmap, 0, 0, width, height);
  const { data } = context.getImageData(0, 0, width, height);
  const brightness = new Uint8Array(width * height);
  for (let pixel = 0; pixel < brightness.length; pixel++) {
    const [red = 0, green = 0, blue = 0] = data.subarray(pixel * 4, pixel * 4 + 3);
    brightness[pixel] = (red * 299 + green * 587 + blue * 114) / 1000;
  }
  return readQrCode(brightness, width);
}
