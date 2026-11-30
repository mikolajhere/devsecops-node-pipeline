import crypto from 'node:crypto';
import type { ValidatedNoteInput } from './security.js';

export interface SecurityNote extends ValidatedNoteInput {
  id: string;
  createdAt: string;
}

export class NoteStore {
  private readonly items: SecurityNote[] = [];

  list(): SecurityNote[] {
    return this.items.map((item) => ({ ...item }));
  }

  add(input: ValidatedNoteInput): SecurityNote {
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
