export type AudioCodec = 'opus' | 'pcm_s16le';
export type VoiceSessionStatus = 'ready' | 'streaming' | 'completed' | 'archived';

export interface VadSegment {
  startMs: number;
  endMs: number;
  peakEnergy: number;
}

export interface CreateVoiceSessionInput {
  locale: string;
  voiceProfile: string;
  codec?: AudioCodec;
  sampleRateHz?: number;
  frameEnergies: number[];
  vadThreshold?: number;
}

export interface UpdateVoiceSessionInput {
  expectedVersion: number;
  status?: VoiceSessionStatus;
  locale?: string;
  voiceProfile?: string;
}

export interface VoiceSessionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  locale: string;
  voiceProfile: string;
  codec: AudioCodec;
  sampleRateHz: number;
  vadSegments: VadSegment[];
  chunkCount: number;
  ttfaMs: number;
  status: VoiceSessionStatus;
  auditChecksum: string;
  sessionHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const ALLOWED_CODECS: readonly AudioCodec[] = ['opus', 'pcm_s16le'];
const ALLOWED_STATUSES: readonly VoiceSessionStatus[] = ['ready', 'streaming', 'completed', 'archived'];
const ALLOWED_SAMPLE_RATES: readonly number[] = [8000, 16000, 22050, 24000, 44100, 48000];
const LOCALE_PATTERN = /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/;

export const DEFAULT_VAD_THRESHOLD = 0.02;
export const DEFAULT_FRAME_DURATION_MS = 20;

export function detectVadEndpoints(
  frameEnergies: readonly number[],
  threshold = DEFAULT_VAD_THRESHOLD,
  frameDurationMs = DEFAULT_FRAME_DURATION_MS,
): VadSegment[] {
  if (
    frameEnergies.length === 0 ||
    !Number.isFinite(threshold) ||
    threshold <= 0 ||
    !Number.isFinite(frameDurationMs) ||
    frameDurationMs <= 0
  ) {
    return [];
  }

  const segments: VadSegment[] = [];
  let inSpeech = false;
  let segmentStartMs = 0;
  let peakEnergy = 0;

  for (let i = 0; i < frameEnergies.length; i += 1) {
    const energy = frameEnergies[i];
    if (Number.isFinite(energy) && energy >= threshold) {
      if (!inSpeech) {
        inSpeech = true;
        segmentStartMs = i * frameDurationMs;
        peakEnergy = energy;
      } else if (energy > peakEnergy) {
        peakEnergy = energy;
      }
    } else if (inSpeech) {
      segments.push({
        startMs: segmentStartMs,
        endMs: i * frameDurationMs,
        peakEnergy: Number(peakEnergy.toFixed(4)),
      });
      inSpeech = false;
      peakEnergy = 0;
    }
  }

  if (inSpeech) {
    segments.push({
      startMs: segmentStartMs,
      endMs: frameEnergies.length * frameDurationMs,
      peakEnergy: Number(peakEnergy.toFixed(4)),
    });
  }

  return segments;
}

export function validateCreateVoiceSessionInput(raw: unknown): ValidationResult<CreateVoiceSessionInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const locale = typeof obj.locale === 'string' ? obj.locale.trim() : '';
  if (!locale || locale.length > 32 || !LOCALE_PATTERN.test(locale)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'locale must be a valid BCP-47 language tag (e.g., en-US, hi-IN).',
    };
  }

  const voiceProfile = typeof obj.voiceProfile === 'string' ? obj.voiceProfile.trim() : '';
  if (!voiceProfile || voiceProfile.length > 80) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'voiceProfile must be a non-empty string (<= 80 chars).',
    };
  }

  const out: CreateVoiceSessionInput = {
    locale,
    voiceProfile,
    frameEnergies: [],
  };

  if (obj.codec !== undefined) {
    const codec = typeof obj.codec === 'string' ? obj.codec.trim() : '';
    if (!ALLOWED_CODECS.includes(codec as AudioCodec)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `codec must be one of: ${ALLOWED_CODECS.join(', ')}.`,
      };
    }
    out.codec = codec as AudioCodec;
  }

  if (obj.sampleRateHz !== undefined) {
    if (
      typeof obj.sampleRateHz !== 'number' ||
      !Number.isInteger(obj.sampleRateHz) ||
      !ALLOWED_SAMPLE_RATES.includes(obj.sampleRateHz)
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `sampleRateHz must be one of: ${ALLOWED_SAMPLE_RATES.join(', ')}.`,
      };
    }
    out.sampleRateHz = obj.sampleRateHz;
  }

  if (!Array.isArray(obj.frameEnergies) || obj.frameEnergies.length === 0 || obj.frameEnergies.length > 5000) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'frameEnergies must be a non-empty number array (<= 5000 frames).',
    };
  }
  const frameEnergies: number[] = [];
  for (const frame of obj.frameEnergies) {
    if (typeof frame !== 'number' || !Number.isFinite(frame) || frame < 0 || frame > 1) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Each frame energy must be a finite number in [0, 1].',
      };
    }
    frameEnergies.push(frame);
  }
  out.frameEnergies = frameEnergies;

  if (obj.vadThreshold !== undefined) {
    if (
      typeof obj.vadThreshold !== 'number' ||
      !Number.isFinite(obj.vadThreshold) ||
      obj.vadThreshold <= 0 ||
      obj.vadThreshold > 1
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'vadThreshold must be a finite number in (0, 1].',
      };
    }
    out.vadThreshold = obj.vadThreshold;
  }

  return { ok: true, value: out };
}

export function validateUpdateVoiceSessionInput(raw: unknown): ValidationResult<UpdateVoiceSessionInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateVoiceSessionInput = { expectedVersion: obj.expectedVersion };

  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim() : '';
    if (!ALLOWED_STATUSES.includes(status as VoiceSessionStatus)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `status must be one of: ${ALLOWED_STATUSES.join(', ')}.`,
      };
    }
    out.status = status as VoiceSessionStatus;
  }

  if (obj.locale !== undefined) {
    const locale = typeof obj.locale === 'string' ? obj.locale.trim() : '';
    if (!locale || locale.length > 32 || !LOCALE_PATTERN.test(locale)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'locale must be a valid BCP-47 language tag (e.g., en-US, hi-IN).',
      };
    }
    out.locale = locale;
  }

  if (obj.voiceProfile !== undefined) {
    const voiceProfile = typeof obj.voiceProfile === 'string' ? obj.voiceProfile.trim() : '';
    if (!voiceProfile || voiceProfile.length > 80) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'voiceProfile must be a non-empty string (<= 80 chars).',
      };
    }
    out.voiceProfile = voiceProfile;
  }

  if (out.status === undefined && out.locale === undefined && out.voiceProfile === undefined) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one updatable field is required.',
    };
  }

  return { ok: true, value: out };
}
