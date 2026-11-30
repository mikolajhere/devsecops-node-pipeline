import crypto from 'node:crypto';
import type { ValidatedNoteInput } from './security.js';

export interface SecurityNote extends ValidatedNoteInput {
  id: string;
  createdAt: string;
}

export class StoreLimitError extends Error {}

export class NoteStore {
  private readonly items: SecurityNote[] = [];

  constructor(private readonly maxItems = 1000) {}

  list(limit = 50, offset = 0): { items: SecurityNote[]; total: number } {
    const safeLimit = Math.min(Math.max(1, limit), 100);
    const safeOffset = Math.max(0, offset);
    return {
      items: this.items.slice(safeOffset, safeOffset + safeLimit).map((item) => ({ ...item })),
      total: this.items.length,
    };
  }

  add(input: ValidatedNoteInput): SecurityNote {
    if (this.items.length >= this.maxItems) {
      throw new StoreLimitError('Maximum note capacity reached');
    }
    const note: SecurityNote = {
      id: crypto.randomUUID(),
      title: input.title,
      body: input.body,
      severity: input.severity,
      createdAt: new Date().toISOString(),
    };
    this.items.push(note);
    return { ...note };
  }
}
