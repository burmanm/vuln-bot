/** The files the fix stage writes into `--fix-dir`, and the publish stage reads (untrusted there). */
export const FIX_FILES = { session: "session.json", result: "result.json", patch: "patch.diff", transcript: "transcript.jsonl", record: "record.json" } as const;
