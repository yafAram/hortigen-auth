
import {
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

import type {
  TotpServicePort,
  TotpVerificationResult,
} from '../../application/ports/totp-service.port.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const SECRET_BYTES = 20;
const TIME_STEP_SECONDS = 30;
const CODE_DIGITS = 6;
const CODE_MODULUS = 10 ** CODE_DIGITS;

const ALLOWED_WINDOW_OFFSETS = [-1, 0] as const;

/**
 * Adaptador TOTP basado en las primitivas criptográficas de Node.js.
 *
 * Implementa RFC 6238 utilizando HMAC-SHA-1 y códigos de seis dígitos.
 *
 * No persiste secretos ni conoce el proveedor de cifrado.
 */
export class NodeTotpService implements TotpServicePort {

  public generateSecret(): string {
    return this.encodeBase32(randomBytes(SECRET_BYTES));
  }

  public generateCode(
    secret: string,
    timestampMs: number,
  ): string {
    this.validateTimestamp(timestampMs);

    const secretBytes = this.decodeBase32(secret);
    const timeStep = this.getTimeStep(timestampMs);

    return this.calculateCode(secretBytes, timeStep);
  }

  public verifyCode(
    secret: string,
    code: string,
    timestampMs: number,
  ): TotpVerificationResult {

    this.validateTimestamp(timestampMs);

    if (!/^\d{6}$/.test(code)) {
      return {
        accepted: false,
        timeStep: null,
      };
    }

    const secretBytes = this.decodeBase32(secret);
    const currentStep = this.getTimeStep(timestampMs);

    const suppliedCode = Buffer.from(code, 'ascii');

    let matchedStep: number | null = null;

    /*
     * Evaluamos toda la ventana permitida, sin terminar
     * anticipadamente al encontrar una coincidencia.
     */
    for (const offset of ALLOWED_WINDOW_OFFSETS) {
      const candidateStep = currentStep + offset;

      if (candidateStep < 0) {
        continue;
      }

      const expectedCode = Buffer.from(
        this.calculateCode(secretBytes, candidateStep),
        'ascii',
      );

      const matches = timingSafeEqual(
        suppliedCode,
        expectedCode,
      );

      if (matches) {
        matchedStep = candidateStep;
      }
    }

    return {
      accepted: matchedStep !== null,
      timeStep: matchedStep,
    };
  }

  private calculateCode(
    secret: Buffer,
    timeStep: number,
  ): string {

    const counter = Buffer.alloc(8);

    counter.writeBigUInt64BE(BigInt(timeStep));

    const digest = createHmac('sha1', secret)
      .update(counter)
      .digest();

    const offset = digest[digest.length - 1]! & 0x0f;

    const binary =
      ((digest[offset]! & 0x7f) << 24) |
      ((digest[offset + 1]! & 0xff) << 16) |
      ((digest[offset + 2]! & 0xff) << 8) |
      (digest[offset + 3]! & 0xff);

    const otp = binary % CODE_MODULUS;

    return otp.toString().padStart(CODE_DIGITS, '0');
  }

  private getTimeStep(timestampMs: number): number {
    return Math.floor(
      timestampMs / 1000 / TIME_STEP_SECONDS,
    );
  }

  private validateTimestamp(timestampMs: number): void {
    if (
      !Number.isSafeInteger(timestampMs) ||
      timestampMs < 0
    ) {
      throw new Error(
        'La marca de tiempo TOTP no es válida.',
      );
    }
  }

  private encodeBase32(input: Buffer): string {
    let accumulator = 0;
    let bitsAvailable = 0;
    let output = '';

    for (const byte of input) {
      accumulator = (accumulator << 8) | byte;
      bitsAvailable += 8;

      while (bitsAvailable >= 5) {
        bitsAvailable -= 5;

        const index =
          (accumulator >> bitsAvailable) & 0x1f;

        output += BASE32_ALPHABET[index]!;
      }
    }

    if (bitsAvailable > 0) {
      const index =
        (accumulator << (5 - bitsAvailable)) & 0x1f;

      output += BASE32_ALPHABET[index]!;
    }

    return output;
  }

  private decodeBase32(input: string): Buffer {
    if (
      input.length === 0 ||
      !/^[A-Z2-7]+$/i.test(input) ||
      input.length % 8 === 1
    ) {
      throw new Error('El secreto TOTP no es válido.');
    }

    const normalized = input.toUpperCase();

    let accumulator = 0;
    let bitsAvailable = 0;

    const output: number[] = [];

    for (const character of normalized) {
      const value = BASE32_ALPHABET.indexOf(character);

      if (value < 0) {
        throw new Error('El secreto TOTP no es válido.');
      }

      accumulator = (accumulator << 5) | value;
      bitsAvailable += 5;

      if (bitsAvailable >= 8) {
        bitsAvailable -= 8;

        output.push(
          (accumulator >> bitsAvailable) & 0xff,
        );
      }
    }

    const decoded = Buffer.from(output);

    /*
     * Exigimos una representación Base32 canónica.
     * Esto evita aceptar valores ambiguos o mal codificados.
     */
    if (this.encodeBase32(decoded) !== normalized) {
      throw new Error('El secreto TOTP no es válido.');
    }

    return decoded;
  }
}
