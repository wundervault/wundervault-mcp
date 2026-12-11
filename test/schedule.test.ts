import { describe, expect, it } from 'vitest';
import {
  DAYS,
  dueKind,
  lastSlot,
  periodMs,
  validateSchedule,
  type Day,
  type JobSchedule,
} from '../src/schedule.js';

const NY = 'America/New_York';
const NOW_MS = Date.parse('2026-03-07T12:00:00Z');

function job(
  schedule: JobSchedule,
  appliedAt = '2026-01-01T00:00:00.000Z',
): {
  state: string;
  applied_at: string;
  last_scheduled: string | null;
  def: { schedule: JobSchedule };
} {
  return {
    state: 'active',
    applied_at: appliedAt,
    last_scheduled: null,
    def: { schedule },
  };
}

function slotAt(
  now: string,
  schedule: JobSchedule,
  appliedAt?: string | Date,
): string | undefined {
  return lastSlot(new Date(now), schedule, appliedAt)?.toISOString();
}

function distinctSlots(
  start: string,
  end: string,
  schedule: JobSchedule,
): string[] {
  const slots = new Set<string>();
  for (
    let ms = Date.parse(start);
    ms <= Date.parse(end);
    ms += 60_000
  ) {
    const slot = lastSlot(new Date(ms), schedule);
    expect(slot).not.toBeNull();
    if (slot) {
      expect(slot.getTime()).toBeLessThanOrEqual(ms);
      slots.add(slot.toISOString());
    }
  }
  return [...slots];
}

function wallLabel(iso: string): string {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone: NY,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = formatter.formatToParts(new Date(iso));
  const hour = parts.find(part => part.type === 'hour')!.value;
  const minute = parts.find(part => part.type === 'minute')!.value;
  return `${hour}:${minute}`;
}

describe('validateSchedule', () => {
  it('exports weekdays in canonical order', () => {
    expect(DAYS).toEqual(['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']);
  });

  const accepted: JobSchedule[] = [
    { kind: 'daily', time: '00:00', tz: 'UTC' },
    { kind: 'daily', time: '23:59', tz: NY },
    { kind: 'daily', time: '05:00', tz: NY, days: ['mon'] },
    {
      kind: 'daily',
      time: '13:30',
      tz: NY,
      days: ['mon', 'tue', 'wed', 'thu', 'fri'],
    },
    {
      kind: 'daily',
      time: '08:00',
      tz: 'UTC',
      days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sun'],
    },
    { kind: 'every', hours: 1, tz: 'UTC' },
    { kind: 'every', hours: 24, tz: NY },
    { kind: 'minutes', every: 15, offset: 0, tz: 'UTC' },
    { kind: 'minutes', every: 15, offset: 14, tz: NY },
    { kind: 'minutes', every: 30, offset: 0, tz: 'UTC' },
    { kind: 'minutes', every: 30, offset: 29, tz: NY },
    { kind: 'monthly', day: 1, time: '04:30', tz: NY },
    { kind: 'monthly', day: 28, time: '23:59', tz: 'UTC' },
  ];

  it.each(accepted)('accepts and copies $kind: %j', schedule => {
    const result = validateSchedule(schedule, NOW_MS);
    expect(result).toEqual({ ok: true, schedule });
    if (!result.ok) throw new Error(result.reason);
    expect(result.schedule).not.toBe(schedule);
  });

  it('copies the optional days array independently', () => {
    const days: Day[] = ['mon', 'wed', 'fri'];
    const input: JobSchedule = {
      kind: 'daily',
      time: '08:00',
      tz: NY,
      days,
    };
    const result = validateSchedule(input, NOW_MS);
    if (!result.ok || result.schedule.kind !== 'daily') {
      throw new Error('Expected a valid daily schedule');
    }
    expect(result.schedule.days).not.toBe(days);
    days[0] = 'tue';
    expect(result.schedule.days).toEqual(['mon', 'wed', 'fri']);
    result.schedule.days!.push('sun');
    expect(days).toEqual(['tue', 'wed', 'fri']);
  });

  it('does not introduce days when absent', () => {
    const result = validateSchedule(
      { kind: 'daily', time: '06:20', tz: 'UTC' },
      NOW_MS,
    );
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(Object.keys(result.schedule).sort()).toEqual(['kind', 'time', 'tz']);
    }
  });

  const badSchedules: Array<[string, unknown]> = [
    ['null', null],
    ['undefined', undefined],
    ['array', []],
    ['string', 'daily'],
    ['number', 15],
    ['empty object', {}],
    ['unknown kind', { kind: 'weekly', time: '06:20', tz: 'UTC' }],
    ['missing kind', { time: '06:20', tz: 'UTC' }],
    ['missing daily time', { kind: 'daily', tz: 'UTC' }],
    ['missing daily tz', { kind: 'daily', time: '06:20' }],
    ['missing every tz', { kind: 'every', hours: 6 }],
    ['missing minutes tz', { kind: 'minutes', every: 15, offset: 7 }],
    ['missing monthly tz', { kind: 'monthly', day: 1, time: '04:30' }],
    ['empty days', { kind: 'daily', time: '06:20', tz: 'UTC', days: [] }],
    ['seven days', { kind: 'daily', time: '06:20', tz: 'UTC', days: [...DAYS] }],
    ['duplicate days', { kind: 'daily', time: '06:20', tz: 'UTC', days: ['mon', 'mon'] }],
    ['unsorted days', { kind: 'daily', time: '06:20', tz: 'UTC', days: ['fri', 'mon'] }],
    ['unknown day', { kind: 'daily', time: '06:20', tz: 'UTC', days: ['monday'] }],
    ['uppercase day', { kind: 'daily', time: '06:20', tz: 'UTC', days: ['MON'] }],
    ['non-string day', { kind: 'daily', time: '06:20', tz: 'UTC', days: [1] }],
    ['days string', { kind: 'daily', time: '06:20', tz: 'UTC', days: 'mon' }],
    ['undefined days', { kind: 'daily', time: '06:20', tz: 'UTC', days: undefined }],
    ['null days', { kind: 'daily', time: '06:20', tz: 'UTC', days: null }],
    ['sparse days', { kind: 'daily', time: '06:20', tz: 'UTC', days: new Array<Day>(1) }],
    ['non-string time', { kind: 'daily', time: 620, tz: 'UTC' }],
    ['short time', { kind: 'daily', time: '6:20', tz: 'UTC' }],
    ['hour 24', { kind: 'daily', time: '24:00', tz: 'UTC' }],
    ['minute 60', { kind: 'daily', time: '23:60', tz: 'UTC' }],
    ['time with seconds', { kind: 'daily', time: '06:20:00', tz: 'UTC' }],
    ['time whitespace', { kind: 'daily', time: '06:20 ', tz: 'UTC' }],
    ['hours missing', { kind: 'every', tz: 'UTC' }],
    ['hours zero', { kind: 'every', hours: 0, tz: 'UTC' }],
    ['hours negative', { kind: 'every', hours: -1, tz: 'UTC' }],
    ['hours 25', { kind: 'every', hours: 25, tz: 'UTC' }],
    ['hours fractional', { kind: 'every', hours: 1.5, tz: 'UTC' }],
    ['hours string', { kind: 'every', hours: '6', tz: 'UTC' }],
    ['hours NaN', { kind: 'every', hours: NaN, tz: 'UTC' }],
    ['hours infinite', { kind: 'every', hours: Infinity, tz: 'UTC' }],
    ['minutes every 10', { kind: 'minutes', every: 10, offset: 0, tz: 'UTC' }],
    ['minutes every 60', { kind: 'minutes', every: 60, offset: 0, tz: 'UTC' }],
    ['minutes every string', { kind: 'minutes', every: '15', offset: 0, tz: 'UTC' }],
    ['minutes every missing', { kind: 'minutes', offset: 0, tz: 'UTC' }],
    ['offset missing', { kind: 'minutes', every: 15, tz: 'UTC' }],
    ['offset equals 15', { kind: 'minutes', every: 15, offset: 15, tz: 'UTC' }],
    ['offset equals 30', { kind: 'minutes', every: 30, offset: 30, tz: 'UTC' }],
    ['offset above every', { kind: 'minutes', every: 15, offset: 99, tz: 'UTC' }],
    ['offset negative', { kind: 'minutes', every: 15, offset: -1, tz: 'UTC' }],
    ['offset fractional', { kind: 'minutes', every: 15, offset: 0.5, tz: 'UTC' }],
    ['offset string', { kind: 'minutes', every: 15, offset: '7', tz: 'UTC' }],
    ['offset NaN', { kind: 'minutes', every: 15, offset: NaN, tz: 'UTC' }],
    ['day missing', { kind: 'monthly', time: '04:30', tz: 'UTC' }],
    ['day zero', { kind: 'monthly', day: 0, time: '04:30', tz: 'UTC' }],
    ['day 29', { kind: 'monthly', day: 29, time: '04:30', tz: 'UTC' }],
    ['day fractional', { kind: 'monthly', day: 1.5, time: '04:30', tz: 'UTC' }],
    ['day string', { kind: 'monthly', day: '1', time: '04:30', tz: 'UTC' }],
    ['monthly time missing', { kind: 'monthly', day: 1, tz: 'UTC' }],
    ['monthly time invalid', { kind: 'monthly', day: 1, time: '4:30', tz: 'UTC' }],
    ['daily extra key', { kind: 'daily', time: '06:20', tz: 'UTC', hours: 6 }],
    ['daily days extra key', { kind: 'daily', time: '06:20', tz: 'UTC', days: ['mon'], extra: true }],
    ['every extra key', { kind: 'every', hours: 6, tz: 'UTC', time: '06:20' }],
    ['minutes extra key', { kind: 'minutes', every: 15, offset: 7, tz: 'UTC', days: ['mon'] }],
    ['monthly extra key', { kind: 'monthly', day: 1, time: '04:30', tz: 'UTC', hours: 6 }],
    ['symbol key', { kind: 'daily', time: '06:20', tz: 'UTC', [Symbol('extra')]: true }],
  ];

  it.each(badSchedules)('refuses bad schedule: %s', (_name, schedule) => {
    expect(validateSchedule(schedule, NOW_MS)).toEqual({
      ok: false,
      reason: 'bad schedule',
    });
  });

  const invalidTimezones: unknown[] = [
    undefined,
    null,
    123,
    '',
    'x'.repeat(65),
    'Not/A_Real_Timezone',
    ' UTC ',
  ];

  it.each(invalidTimezones.map(tz => [tz]))(
    'refuses an explicitly invalid timezone: %j',
    tz => {
      for (const schedule of accepted) {
        expect(validateSchedule({ ...schedule, tz }, NOW_MS)).toEqual({
          ok: false,
          reason: 'bad timezone',
        });
      }
    },
  );

  it('checks exact fields before timezone validity', () => {
    expect(validateSchedule({
      kind: 'daily',
      time: '06:20',
      tz: 'Not/A_Real_Timezone',
      extra: true,
    }, NOW_MS)).toEqual({ ok: false, reason: 'bad schedule' });
  });
});

describe('daily schedules and dueKind', () => {
  it('preserves UTC daily behavior and excludes the application slot', () => {
    const schedule: JobSchedule = { kind: 'daily', time: '03:00', tz: 'UTC' };
    const stored = job(schedule, '2026-03-06T03:00:00.000Z');

    expect(slotAt('2026-03-07T02:59:59Z', schedule))
      .toBe('2026-03-06T03:00:00.000Z');
    expect(dueKind(stored, new Date('2026-03-07T02:59:59Z'))).toBeNull();
    expect(dueKind(stored, new Date('2026-03-07T03:00:00Z'))).toBe('schedule');

    stored.last_scheduled = '2026-03-07T03:00:00.000Z';
    expect(dueKind(stored, new Date('2026-03-07T23:00:00Z'))).toBeNull();
    expect(dueKind(stored, new Date('2026-03-08T03:00:00Z'))).toBe('schedule');
  });

  it('does not run a completed Mon–Fri job on Saturday, but runs Monday', () => {
    const schedule: JobSchedule = {
      kind: 'daily',
      time: '09:00',
      tz: NY,
      days: ['mon', 'tue', 'wed', 'thu', 'fri'],
    };
    const stored = job(schedule);
    stored.last_scheduled = '2026-03-06T14:00:00.000Z';

    // Saturday 09:00 EST retains Friday's already-completed slot.
    expect(slotAt('2026-03-07T14:00:00Z', schedule))
      .toBe('2026-03-06T14:00:00.000Z');
    expect(dueKind(stored, new Date('2026-03-07T14:00:00Z'))).toBeNull();

    // Monday 09:00 EDT is a new slot after the DST change.
    expect(slotAt('2026-03-09T13:00:00Z', schedule))
      .toBe('2026-03-09T13:00:00.000Z');
    expect(dueKind(stored, new Date('2026-03-09T13:00:00Z'))).toBe('schedule');
  });

  it('searches back a full week for a single-weekday schedule', () => {
    const schedule: JobSchedule = {
      kind: 'daily',
      time: '09:00',
      tz: NY,
      days: ['mon'],
    };
    expect(slotAt('2026-03-09T12:59:59Z', schedule))
      .toBe('2026-03-02T14:00:00.000Z');
    expect(slotAt('2026-03-09T13:00:00Z', schedule))
      .toBe('2026-03-09T13:00:00.000Z');
  });

  it('coalesces missed days into one catch-up', () => {
    const schedule: JobSchedule = { kind: 'daily', time: '03:00', tz: 'UTC' };
    const stored = job(schedule, '2026-03-06T03:00:00.000Z');
    const now = new Date('2026-03-10T05:00:00Z');

    expect(dueKind(stored, now)).toBe('catch-up');
    expect(lastSlot(now, schedule)?.toISOString())
      .toBe('2026-03-10T03:00:00.000Z');
    stored.last_scheduled = lastSlot(now, schedule)!.toISOString();
    expect(dueKind(stored, now)).toBeNull();
    expect(dueKind(stored, new Date('2026-03-11T03:00:00Z'))).toBe('schedule');
  });

  it('uses a strict one-hour catch-up threshold', () => {
    const stored = job({ kind: 'daily', time: '03:00', tz: 'UTC' });
    expect(dueKind(stored, new Date('2026-03-07T04:00:00Z'))).toBe('schedule');
    expect(dueKind(stored, new Date('2026-03-07T04:00:00.001Z'))).toBe('catch-up');
  });

  it.each(['paused', 'deleted', 'unknown'])('never runs state %s', state => {
    const stored = job({ kind: 'daily', time: '03:00', tz: 'UTC' });
    stored.state = state;
    expect(dueKind(stored, new Date('2026-03-07T03:00:00Z'))).toBeNull();
  });

  it('does not run a slot before the application time', () => {
    const stored = job(
      { kind: 'daily', time: '03:00', tz: 'UTC' },
      '2026-03-07T04:00:00.000Z',
    );
    expect(dueKind(stored, new Date('2026-03-07T05:00:00Z'))).toBeNull();
  });
});

describe('every-N-hours schedules', () => {
  it('keeps the persisted instant anchor, independent of timezone and DST', () => {
    const schedule: JobSchedule = { kind: 'every', hours: 3, tz: NY };
    const anchor = '2026-03-08T00:15:00.000Z';

    expect(lastSlot(new Date('2026-03-08T00:14:00Z'), schedule, anchor)).toBeNull();
    expect(slotAt('2026-03-08T03:14:00Z', schedule, anchor)).toBe(anchor);
    expect(slotAt('2026-03-08T09:20:00Z', schedule, anchor))
      .toBe('2026-03-08T09:15:00.000Z');
    expect(slotAt('2026-03-08T09:20:00Z', schedule, new Date(anchor)))
      .toBe('2026-03-08T09:15:00.000Z');

    const stored = job(schedule, anchor);
    expect(dueKind(stored, new Date(anchor))).toBeNull();
    expect(dueKind(stored, new Date('2026-03-08T03:15:00Z'))).toBe('schedule');
  });

  it('requires a valid anchor', () => {
    const schedule: JobSchedule = { kind: 'every', hours: 6, tz: 'UTC' };
    const now = new Date('2026-03-07T12:00:00Z');
    expect(lastSlot(now, schedule)).toBeNull();
    expect(lastSlot(now, schedule, 'not a date')).toBeNull();
    expect(lastSlot(now, schedule, '2026-03-01')).toBeNull();
    expect(lastSlot(now, schedule, new Date(NaN))).toBeNull();
  });

  it('coalesces missed intervals into one catch-up', () => {
    const schedule: JobSchedule = { kind: 'every', hours: 6, tz: 'UTC' };
    const stored = job(schedule, '2026-03-01T00:15:00.000Z');
    const now = new Date('2026-03-07T08:00:00Z');

    expect(dueKind(stored, now)).toBe('catch-up');
    stored.last_scheduled = lastSlot(now, schedule, stored.applied_at)!.toISOString();
    expect(stored.last_scheduled).toBe('2026-03-07T06:15:00.000Z');
    expect(dueKind(stored, now)).toBeNull();
  });
});

describe('monthly schedules', () => {
  it('runs on day 1 at 04:30 local and handles month/year boundaries', () => {
    const schedule: JobSchedule = {
      kind: 'monthly',
      day: 1,
      time: '04:30',
      tz: NY,
    };
    expect(slotAt('2026-01-01T09:29:59Z', schedule))
      .toBe('2025-12-01T09:30:00.000Z');
    expect(slotAt('2026-01-01T09:30:00Z', schedule))
      .toBe('2026-01-01T09:30:00.000Z');
    expect(slotAt('2026-04-01T08:29:59Z', schedule))
      .toBe('2026-03-01T09:30:00.000Z');
    expect(slotAt('2026-04-01T08:30:00Z', schedule))
      .toBe('2026-04-01T08:30:00.000Z');

    const stored = job(schedule);
    stored.last_scheduled = '2026-03-01T09:30:00.000Z';
    expect(dueKind(stored, new Date('2026-04-01T08:29:59Z'))).toBeNull();
    expect(dueKind(stored, new Date('2026-04-01T08:30:00Z'))).toBe('schedule');
  });

  it('supports day 28 in February without rolling into March', () => {
    const schedule: JobSchedule = {
      kind: 'monthly',
      day: 28,
      time: '04:30',
      tz: 'UTC',
    };
    expect(slotAt('2026-02-28T04:30:00Z', schedule))
      .toBe('2026-02-28T04:30:00.000Z');
    expect(slotAt('2026-03-01T12:00:00Z', schedule))
      .toBe('2026-02-28T04:30:00.000Z');
  });

  it('coalesces missed months into one catch-up', () => {
    const schedule: JobSchedule = {
      kind: 'monthly',
      day: 1,
      time: '04:30',
      tz: NY,
    };
    const stored = job(schedule);
    const now = new Date('2026-06-10T12:00:00Z');

    expect(dueKind(stored, now)).toBe('catch-up');
    stored.last_scheduled = lastSlot(now, schedule)!.toISOString();
    expect(stored.last_scheduled).toBe('2026-06-01T08:30:00.000Z');
    expect(dueKind(stored, now)).toBeNull();
  });

  it('advances a monthly spring-gap time to the next valid minute', () => {
    const schedule: JobSchedule = {
      kind: 'monthly',
      day: 8,
      time: '02:30',
      tz: NY,
    };
    expect(slotAt('2026-03-08T06:59:59Z', schedule))
      .toBe('2026-02-08T07:30:00.000Z');
    expect(slotAt('2026-03-08T07:00:00Z', schedule))
      .toBe('2026-03-08T07:00:00.000Z');
  });
});

describe('minutes schedules', () => {
  it.each(['UTC', NY])('uses :07, :22, :37, :52 in %s', tz => {
    const schedule: JobSchedule = { kind: 'minutes', every: 15, offset: 7, tz };
    const stored = job(schedule);

    expect(slotAt('2026-03-09T13:06:59Z', schedule))
      .toBe('2026-03-09T12:52:00.000Z');

    for (const minute of ['07', '22', '37', '52']) {
      const iso = `2026-03-09T13:${minute}:00.000Z`;
      const now = new Date(iso);
      expect(lastSlot(now, schedule)?.toISOString()).toBe(iso);
      expect(dueKind(stored, now)).toBe('schedule');
      stored.last_scheduled = iso;
      expect(dueKind(stored, new Date(now.getTime() + 59_999))).toBeNull();
    }
  });

  it('after three hours down only offers the latest slot, never a catch-up', () => {
    const schedule: JobSchedule = {
      kind: 'minutes',
      every: 15,
      offset: 7,
      tz: NY,
    };
    const stored = job(schedule);
    stored.last_scheduled = '2026-03-09T13:07:00.000Z';
    const now = new Date('2026-03-09T16:07:00Z');

    expect(lastSlot(now, schedule)?.toISOString())
      .toBe('2026-03-09T16:07:00.000Z');
    expect(dueKind(stored, now)).toBe('schedule');
    stored.last_scheduled = lastSlot(now, schedule)!.toISOString();
    expect(dueKind(stored, now)).toBeNull();
  });

  it('keeps its real-time cadence through the repeated hour (review s2 r2 B2)', () => {
    const schedule: JobSchedule = { kind: 'minutes', every: 15, offset: 7, tz: NY };
    const stored = job(schedule);
    // 06:10Z is 01:10 EST, the second time round: the second 01:07 (06:07Z) is a slot of its own.
    expect(slotAt('2026-11-01T06:10:00Z', schedule)).toBe('2026-11-01T06:07:00.000Z');
    expect(dueKind(stored, new Date('2026-11-01T06:10:00Z'))).toBe('schedule');
  });

  it('uses a strict every-minutes age limit', () => {
    const stored = job({ kind: 'minutes', every: 30, offset: 0, tz: NY });
    expect(slotAt('2026-11-02T15:44:00Z', stored.def.schedule)).toBe('2026-11-02T15:30:00.000Z');
    expect(dueKind(stored, new Date('2026-11-02T15:44:00Z'))).toBe('schedule');
    // Already run for 15:30: nothing more until 16:00.
    stored.last_scheduled = '2026-11-02T15:30:00.000Z';
    expect(dueKind(stored, new Date('2026-11-02T15:59:59Z'))).toBeNull();
    expect(dueKind(stored, new Date('2026-11-02T16:00:00Z'))).toBe('schedule');
  });
});

describe('New York DST in 2026', () => {
  it('runs daily 02:30 at 03:00 on March 8', () => {
    const schedule: JobSchedule = { kind: 'daily', time: '02:30', tz: NY };
    const stored = job(schedule);
    stored.last_scheduled = '2026-03-07T07:30:00.000Z';

    expect(slotAt('2026-03-08T06:59:59Z', schedule))
      .toBe('2026-03-07T07:30:00.000Z');
    expect(dueKind(stored, new Date('2026-03-08T06:59:59Z'))).toBeNull();
    expect(slotAt('2026-03-08T07:00:00Z', schedule))
      .toBe('2026-03-08T07:00:00.000Z');
    expect(dueKind(stored, new Date('2026-03-08T07:00:00Z'))).toBe('schedule');

    stored.last_scheduled = '2026-03-08T07:00:00.000Z';
    expect(dueKind(stored, new Date('2026-03-08T07:30:00Z'))).toBeNull();
    expect(slotAt('2026-03-09T07:00:00Z', schedule))
      .toBe('2026-03-09T06:30:00.000Z');
  });

  it('runs daily 01:30 only at its first occurrence on November 1', () => {
    const schedule: JobSchedule = { kind: 'daily', time: '01:30', tz: NY };
    const stored = job(schedule);
    stored.last_scheduled = '2026-10-31T05:30:00.000Z';

    expect(slotAt('2026-11-01T05:29:59Z', schedule))
      .toBe('2026-10-31T05:30:00.000Z');
    expect(dueKind(stored, new Date('2026-11-01T05:30:00Z'))).toBe('schedule');
    stored.last_scheduled = '2026-11-01T05:30:00.000Z';

    expect(slotAt('2026-11-01T06:30:00Z', schedule))
      .toBe('2026-11-01T05:30:00.000Z');
    expect(slotAt('2026-11-01T06:45:00Z', schedule))
      .toBe('2026-11-01T05:30:00.000Z');
    expect(dueKind(stored, new Date('2026-11-01T06:30:00Z'))).toBeNull();
    expect(dueKind(stored, new Date('2026-11-01T06:45:00Z'))).toBeNull();
  });

  it('applies DST gap handling to selected weekdays too', () => {
    const schedule: JobSchedule = {
      kind: 'daily',
      time: '02:30',
      tz: NY,
      days: ['sun'],
    };
    expect(slotAt('2026-03-08T06:59:59Z', schedule))
      .toBe('2026-03-01T07:30:00.000Z');
    expect(slotAt('2026-03-08T07:00:00Z', schedule))
      .toBe('2026-03-08T07:00:00.000Z');
  });

  it('runs every real half hour through the repeated hour', () => {
    const schedule: JobSchedule = { kind: 'minutes', every: 30, offset: 0, tz: NY };
    const throughRepeat = distinctSlots('2026-11-01T05:00:00Z', '2026-11-01T07:00:00Z', schedule);
    expect(throughRepeat).toEqual([
      '2026-11-01T05:00:00.000Z', '2026-11-01T05:30:00.000Z',
      '2026-11-01T06:00:00.000Z', '2026-11-01T06:30:00.000Z',
      '2026-11-01T07:00:00.000Z',
    ]);
    expect(throughRepeat.map(wallLabel)).toEqual(['01:00', '01:30', '01:00', '01:30', '02:00']);
  });

  it('runs :07 twice in the repeated wall hour, an hour apart', () => {
    const schedule: JobSchedule = { kind: 'minutes', every: 15, offset: 7, tz: NY };
    const slots = distinctSlots('2026-11-01T05:00:00Z', '2026-11-01T07:07:00Z', schedule);
    const atSeven = slots.filter(iso => wallLabel(iso).endsWith(':07'));
    expect(atSeven).toEqual(['2026-11-01T05:07:00.000Z', '2026-11-01T06:07:00.000Z', '2026-11-01T07:07:00.000Z']);
    expect(atSeven.map(wallLabel)).toEqual(['01:07', '01:07', '02:07']);
  });

  it('has no half-hour slots in the skipped spring hour', () => {
    const schedule: JobSchedule = {
      kind: 'minutes',
      every: 30,
      offset: 0,
      tz: NY,
    };
    const slots = distinctSlots(
      '2026-03-08T06:00:00Z',
      '2026-03-08T08:00:00Z',
      schedule,
    );

    expect(slots).toEqual([
      '2026-03-08T06:00:00.000Z',
      '2026-03-08T06:30:00.000Z',
      '2026-03-08T07:00:00.000Z',
      '2026-03-08T07:30:00.000Z',
      '2026-03-08T08:00:00.000Z',
    ]);
    expect(slots.map(wallLabel))
      .toEqual(['01:00', '01:30', '03:00', '03:30', '04:00']);
    expect(slots.some(iso => wallLabel(iso).startsWith('02:'))).toBe(false);
  });

  it('does not move skipped offset slots onto 03:00', () => {
    const schedule: JobSchedule = {
      kind: 'minutes',
      every: 15,
      offset: 7,
      tz: NY,
    };
    expect(slotAt('2026-03-08T07:00:00Z', schedule))
      .toBe('2026-03-08T06:52:00.000Z');
    expect(slotAt('2026-03-08T07:06:59Z', schedule))
      .toBe('2026-03-08T06:52:00.000Z');
    expect(slotAt('2026-03-08T07:07:00Z', schedule))
      .toBe('2026-03-08T07:07:00.000Z');
  });
});

describe('invalid now', () => {
  const schedules: JobSchedule[] = [
    { kind: 'daily', time: '03:00', tz: 'UTC' },
    { kind: 'daily', time: '03:00', tz: NY, days: ['mon'] },
    { kind: 'every', hours: 6, tz: 'UTC' },
    { kind: 'minutes', every: 15, offset: 7, tz: NY },
    { kind: 'monthly', day: 1, time: '04:30', tz: 'UTC' },
  ];

  it.each(schedules)('returns no slot for $kind', schedule => {
    const stored = job(schedule);
    expect(lastSlot(new Date(NaN), schedule, stored.applied_at)).toBeNull();
    expect(dueKind(stored, new Date(NaN))).toBeNull();
  });
});

describe('periodMs and timeout-period boundaries', () => {
  const cases: Array<[JobSchedule, number]> = [
    [{ kind: 'daily', time: '06:20', tz: 'UTC' }, 86_400_000],
    [{
      kind: 'daily',
      time: '06:20',
      tz: NY,
      days: ['mon'],
    }, 86_400_000],
    [{ kind: 'every', hours: 1, tz: 'UTC' }, 3_600_000],
    [{ kind: 'every', hours: 6, tz: NY }, 21_600_000],
    [{ kind: 'every', hours: 24, tz: 'UTC' }, 86_400_000],
    [{ kind: 'minutes', every: 15, offset: 7, tz: NY }, 900_000],
    [{ kind: 'minutes', every: 30, offset: 29, tz: 'UTC' }, 1_800_000],
    [{ kind: 'monthly', day: 1, time: '04:30', tz: NY }, 2_419_200_000],
    [{ kind: 'monthly', day: 28, time: '04:30', tz: 'UTC' }, 2_419_200_000],
  ];

  it.each(cases)('returns the specified conservative period for %j', (schedule, ms) => {
    expect(periodMs(schedule)).toBe(ms);
  });

  it.each([15, 30] as const)(
    'provides the strict timeout boundary for every %i minutes',
    every => {
      const schedule: JobSchedule = {
        kind: 'minutes',
        every,
        offset: 0,
        tz: 'UTC',
      };
      // Job-order validation uses timeout_s * 1000 < periodMs(schedule).
      const below = every * 60 - 1;
      const equal = every * 60;
      const above = every * 60 + 1;

      expect(below * 1000 < periodMs(schedule)).toBe(true);
      expect(equal * 1000 < periodMs(schedule)).toBe(false);
      expect(above * 1000 < periodMs(schedule)).toBe(false);
    },
  );
});

describe('scheduleText (what an agent sees in vault_jobs)', () => {
  it('names every kind', async () => {
    const { scheduleText } = await import('../src/schedule.js');
    expect(scheduleText({ schedule_kind: 'daily', schedule_time: '06:20', tz: 'UTC' })).toBe('daily at 06:20 (UTC)');
    expect(scheduleText({ schedule_kind: 'daily', schedule_time: '13:30', schedule_days: 'mon,tue,wed,thu,fri', tz: 'UTC' }))
      .toBe('mon, tue, wed, thu, fri at 13:30 (UTC)');
    expect(scheduleText({ schedule_kind: 'every', schedule_hours: 1, tz: 'UTC' })).toBe('every 1 hour (UTC)');
    expect(scheduleText({ schedule_kind: 'minutes', schedule_every: 15, schedule_offset: 7, tz: 'UTC' }))
      .toBe('every 15 minutes, from minute 7 of each hour (UTC)');
    expect(scheduleText({ schedule_kind: 'monthly', schedule_day: 1, schedule_time: '04:30', tz: 'UTC' }))
      .toBe('monthly on day 1 at 04:30 (UTC)');
    expect(scheduleText({ schedule_kind: 'weekly' })).toBe('schedule unavailable');
  });
});

describe('some days: a missed run is made up only the same day (review s2 r1 B2)', () => {
  it('Mon–Fri job down from Friday 08:00 does not catch up on Saturday; it does later on Friday', async () => {
    const { dueKind } = await import('../src/schedule.js');
    const job = (last?: string) => ({ state: 'active', applied_at: '2026-11-01T00:00:00.000Z', last_scheduled: last ?? null,
      def: { schedule: { kind: 'daily' as const, time: '08:00', tz: 'UTC', days: ['mon', 'tue', 'wed', 'thu', 'fri'] as any } } });
    // Friday 2026-12-11 08:00 UTC slot.
    expect(dueKind(job(), new Date('2026-12-11T15:00:00Z'))).toBe('catch-up');
    expect(dueKind(job(), new Date('2026-12-12T10:00:00Z'))).toBeNull();
    expect(dueKind(job(), new Date('2026-12-14T08:10:00Z'))).toBe('schedule');
  });
});

describe('some days: a late run never starts on the next day (review s2 r2 F1)', () => {
  it('Mon–Fri 23:30 UTC, checked Saturday 00:10: not due', async () => {
    const { dueKind } = await import('../src/schedule.js');
    const job = { state: 'active', applied_at: '2026-11-01T00:00:00.000Z', last_scheduled: null,
      def: { schedule: { kind: 'daily' as const, time: '23:30', tz: 'UTC', days: ['mon', 'tue', 'wed', 'thu', 'fri'] as any } } };
    expect(dueKind(job, new Date('2026-12-11T23:40:00Z'))).toBe('schedule');
    expect(dueKind(job, new Date('2026-12-12T00:10:00Z'))).toBeNull();
  });
});
