export type Day = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';

export const DAYS: readonly Day[] = Object.freeze([
  'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun',
]);

export type JobSchedule =
  | { kind: 'daily'; time: string; tz: string; days?: Day[] }
  | { kind: 'every'; hours: number; tz: string }
  | { kind: 'minutes'; every: 15 | 30; offset: number; tz: string }
  | { kind: 'monthly'; day: number; time: string; tz: string };

type ValidationResult =
  | { ok: true; schedule: JobSchedule }
  | { ok: false; reason: 'bad schedule' | 'bad timezone' };

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const TIME = /^([01]\d|2[0-3]):[0-5]\d$/;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const ownKeys = Reflect.ownKeys(value);
  return ownKeys.length === keys.length &&
    keys.every(key => Object.prototype.hasOwnProperty.call(value, key));
}

function validTime(value: unknown): value is string {
  return typeof value === 'string' && TIME.test(value);
}

function integerIn(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' &&
    Number.isInteger(value) && value >= min && value <= max;
}

function validDays(value: unknown): value is Day[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 6) return false;

  let previous = -1;
  for (const day of value) {
    if (typeof day !== 'string') return false;
    const index = DAYS.indexOf(day as Day);
    if (index <= previous) return false;
    previous = index;
  }
  return true;
}

export function validateSchedule(schedule: unknown, nowMs: number): ValidationResult {
  if (!record(schedule)) return { ok: false, reason: 'bad schedule' };

  const hasDays = Object.prototype.hasOwnProperty.call(schedule, 'days');

  switch (schedule.kind) {
    case 'daily':
      if (!exact(schedule, hasDays
        ? ['kind', 'time', 'tz', 'days']
        : ['kind', 'time', 'tz']) ||
        !validTime(schedule.time) ||
        (hasDays && !validDays(schedule.days))) {
        return { ok: false, reason: 'bad schedule' };
      }
      break;
    case 'every':
      if (!exact(schedule, ['kind', 'hours', 'tz']) ||
        !integerIn(schedule.hours, 1, 24)) {
        return { ok: false, reason: 'bad schedule' };
      }
      break;
    case 'minutes':
      if (!exact(schedule, ['kind', 'every', 'offset', 'tz']) ||
        (schedule.every !== 15 && schedule.every !== 30) ||
        !integerIn(schedule.offset, 0, schedule.every - 1)) {
        return { ok: false, reason: 'bad schedule' };
      }
      break;
    case 'monthly':
      if (!exact(schedule, ['kind', 'day', 'time', 'tz']) ||
        !integerIn(schedule.day, 1, 28) ||
        !validTime(schedule.time)) {
        return { ok: false, reason: 'bad schedule' };
      }
      break;
    default:
      return { ok: false, reason: 'bad schedule' };
  }

  if (typeof schedule.tz !== 'string' ||
    schedule.tz.length < 1 || schedule.tz.length > 64) {
    return { ok: false, reason: 'bad timezone' };
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: schedule.tz }).format(new Date(nowMs));
  } catch {
    return { ok: false, reason: 'bad timezone' };
  }

  switch (schedule.kind) {
    case 'daily':
      return {
        ok: true,
        schedule: {
          kind: 'daily',
          time: schedule.time as string,
          tz: schedule.tz,
          ...(hasDays ? { days: [...schedule.days as Day[]] } : {}),
        },
      };
    case 'every':
      return {
        ok: true,
        schedule: {
          kind: 'every',
          hours: schedule.hours as number,
          tz: schedule.tz,
        },
      };
    case 'minutes':
      return {
        ok: true,
        schedule: {
          kind: 'minutes',
          every: schedule.every as 15 | 30,
          offset: schedule.offset as number,
          tz: schedule.tz,
        },
      };
    case 'monthly':
      return {
        ok: true,
        schedule: {
          kind: 'monthly',
          day: schedule.day as number,
          time: schedule.time as string,
          tz: schedule.tz,
        },
      };
    default:
      return { ok: false, reason: 'bad schedule' };
  }
}

export function periodMs(schedule: JobSchedule): number {
  switch (schedule.kind) {
    case 'daily':
      return DAY_MS;
    case 'every':
      return schedule.hours * HOUR_MS;
    case 'minutes':
      return schedule.every * MINUTE_MS;
    case 'monthly':
      return 28 * DAY_MS;
  }
}

const formatters = new Map<string, Intl.DateTimeFormat>();

function wallMs(ms: number, tz: string): number {
  let formatter = formatters.get(tz);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    });
    formatters.set(tz, formatter);
  }
  const parts: Record<string, number> = {};
  for (const part of formatter.formatToParts(new Date(ms))) {
    if (part.type !== 'literal') parts[part.type] = Number(part.value);
  }
  return Date.UTC(parts.year!, parts.month! - 1, parts.day!, parts.hour!, parts.minute!, parts.second!);
}

function isoMs(v: unknown): number {
  return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(v)
    ? Date.parse(v) : NaN;
}

/** First occurrence of a wall minute, advancing through a DST gap to the next valid minute. */
function wallSlot(target: number, tz: string): number | null {
  const offsets = new Set<number>();
  for (let hours = -48; hours <= 48; hours += 6) {
    const sample = target + hours * 3_600_000;
    offsets.add(wallMs(sample, tz) - sample);
  }
  for (let minutes = 0; minutes <= 24 * 60; minutes++) {
    const wall = target + minutes * 60_000;
    const matches: number[] = [];
    for (const offset of offsets) {
      const instant = wall - offset;
      if (wallMs(instant, tz) === wall) matches.push(instant);
    }
    if (matches.length) return Math.min(...matches);
  }
  return null;
}

/**
 * Search in instant order, not local-clock order: during a repeated hour the
 * latest eligible first occurrence can have a later wall label than "now".
 * Only exact wall-minute matches qualify; skipped minutes are not shifted.
 */
function lastMinutesSlot(
  ms: number,
  schedule: Extract<JobSchedule, { kind: 'minutes' }>,
): Date | null {
  const wholeSecond = Math.floor(ms / 1000) * 1000;
  const offsets = new Set<number>();
  for (let hours = -48; hours <= 48; hours += 6) {
    const sample = wholeSecond + hours * HOUR_MS;
    offsets.add(wallMs(sample, schedule.tz) - sample);
  }

  // Include offsets with historical second components as well as modern ones.
  const candidates = new Set<number>();
  for (const offset of offsets) {
    const start = Math.floor((ms + offset) / MINUTE_MS) * MINUTE_MS - offset;
    // a slot is at most 30 minutes apart; 3 hours also covers a skipped hour (DST)
    for (let minutes = 0; minutes <= 3 * 60; minutes++) {
      candidates.add(start - minutes * MINUTE_MS);
    }
  }

  const descending = [...candidates].sort((a, b) => b - a);
  for (const instant of descending) {
    const wall = wallMs(instant, schedule.tz);
    if (wall % MINUTE_MS !== 0) continue;

    const minute = new Date(wall).getUTCMinutes();
    if ((minute - schedule.offset) % schedule.every !== 0) continue;

    let first = instant;
    for (const offset of offsets) {
      const possible = wall - offset;
      if (possible < first && wallMs(possible, schedule.tz) === wall) {
        first = possible;
      }
    }
    if (first === instant) return new Date(instant);
  }
  return null;
}

/**
 * Every-N-hours schedules need their persisted anchor, supplied as the third argument.
 * Slot zero is applied_at; dueKind deliberately excludes that initial slot.
 */
export function lastSlot(now: Date, schedule: JobSchedule, appliedAt?: string | Date): Date | null {
  const ms = now.getTime();
  if (!Number.isFinite(ms)) return null;
  if (schedule.kind === 'every') {
    const anchor = appliedAt instanceof Date ? appliedAt.getTime() : isoMs(appliedAt);
    if (!Number.isFinite(anchor) || ms < anchor) return null;
    const period = schedule.hours * 3_600_000;
    return new Date(anchor + Math.floor((ms - anchor) / period) * period);
  }
  if (schedule.kind === 'minutes') return lastMinutesSlot(ms, schedule);

  const local = new Date(wallMs(ms, schedule.tz));
  const [hours, minutes] = schedule.time.split(':').map(Number);

  if (schedule.kind === 'monthly') {
    for (let months = 0; months <= 2; months++) {
      const target = Date.UTC(
        local.getUTCFullYear(),
        local.getUTCMonth() - months,
        schedule.day,
        hours,
        minutes,
      );
      const slot = wallSlot(target, schedule.tz);
      if (slot !== null && slot <= ms) return new Date(slot);
    }
    return null;
  }

  const target = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate(), hours, minutes);

  if (schedule.days !== undefined) {
    for (let days = 0; days <= 8; days++) {
      const date = target - days * DAY_MS;
      const weekday = DAYS[(new Date(date).getUTCDay() + 6) % 7]!;
      if (!schedule.days.includes(weekday)) continue;
      const slot = wallSlot(date, schedule.tz);
      if (slot !== null && slot <= ms) {
        // An entirely skipped local date must not move a weekday job onto
        // an unselected weekday.
        const actualDate = new Date(wallMs(slot, schedule.tz));
        const actualDay = DAYS[(actualDate.getUTCDay() + 6) % 7]!;
        if (schedule.days.includes(actualDay)) return new Date(slot);
      }
    }
    return null;
  }

  // Three preceding local dates also cover an entirely skipped calendar date.
  for (let days = 0; days <= 3; days++) {
    const slot = wallSlot(target - days * 86_400_000, schedule.tz);
    if (slot !== null && slot <= ms) return new Date(slot);
  }
  return null;
}

export function dueKind(
  job: {
    state: string;
    applied_at: string;
    last_scheduled?: string | null;
    def: { schedule: JobSchedule };
  },
  now: Date,
): 'schedule' | 'catch-up' | null {
  if (job.state !== 'active') return null;
  const slot = lastSlot(now, job.def.schedule, job.applied_at);
  if (!slot || slot.getTime() <= Date.parse(job.applied_at) ||
    job.last_scheduled === slot.toISOString()) return null;

  const age = now.getTime() - slot.getTime();
  if (job.def.schedule.kind === 'minutes') {
    return age > job.def.schedule.every * MINUTE_MS ? null : 'schedule';
  }
  return age > HOUR_MS ? 'catch-up' : 'schedule';
}
