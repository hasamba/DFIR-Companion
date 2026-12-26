// Which files Windows keeps saved passwords in a PowerShell transcript's OUTPUT lists (#4185). They are the
// files with a 32-character hexadecimal name in ...\Microsoft\Credentials, and a listing of them is a
// search for saved passwords. The lines are read one at a time, before any limit on what is kept, because
// a listing of a whole user profile is thousands of lines long.
//
// Two shapes, the ones the tag rule transcript_saved_password_files reads in a stored output row:
//  - the full path on one line;
//  - a table: a line that ends in the folder, then the file names on the lines below it.
//
// The file names are only counted, never returned: 32 hexadecimal characters look like an MD5. Pure, no AI.

/** The folder, any case. JSON doubles the backslashes, and JSON inside JSON doubles them again. */
const FOLDER = String.raw`\\Microsoft\\{1,8}Credentials`;
const FILE = "[0-9A-F]{32}\\b";
const NAMES_FOLDER = new RegExp(FOLDER, "i");
const ENDS_IN_FOLDER = new RegExp(`${FOLDER}$`, "i");
const FULL_PATH = new RegExp(`(${FOLDER})\\\\{1,8}(${FILE})`, "gi");
const TABLE_FILE = new RegExp(`(?<!\\S)${FILE}`, "gi");
/** Any path from a drive or a share: in a table, the heading of the next folder. */
const ROOTED_PATH = /[A-Za-z]:\\|(?<![\\\w])\\\\[^\\\s]/;
/** The root and the rest of the path that a piece of text ends with; without a root, its last word. */
const PATH_AT_END = /(?:[A-Za-z]:|(?<![\\\w])\\{2,16}[^\\/\s"<>|*?:]{1,255})\\[^"<>|*?:\r\n]{1,400}$/;
const WORD_AT_END = /[^\s"<>|*?:]{1,400}$/;
const PATH_MAX = 400;
/** How far below its folder, or below the file before it, a file name can stand. The tag rule's distance. */
const TABLE_REACH = 1500;

export interface SavedPasswordFolder {
  path: string;
  /** Different files listed in it. */
  files: number;
}

/** Whether the text names the folder Windows keeps saved passwords in. */
export function namesSavedPasswordFolder(text: string): boolean {
  return NAMES_FOLDER.test(text);
}

/** The folder or file path that ends at `end` and begins at `from` or later, with single backslashes. */
export function folderPath(line: string, end: number, from = 0): string {
  const text = line.slice(Math.max(from, end - PATH_MAX), end);
  const single = (path: string) => path.replace(/\\+/g, "\\");
  const rooted = PATH_AT_END.exec(text)?.[0];
  if (rooted) return single(rooted).replace(/^\\/, "\\\\"); // a share keeps its two backslashes
  return single(WORD_AT_END.exec(text)?.[0] ?? text);
}

/** Reads output lines in order and keeps which folders they list such files in. */
export class SavedPasswordScan {
  private readonly found = new Map<string, { path: string; files: Set<string> }>();
  /** The folder a table stands under, and how many characters it still reaches. */
  private open: { path: string; reach: number } | null = null;

  /** Reads one line without trailing blanks; true when it lists a file. */
  read(line: string): boolean {
    if (NAMES_FOLDER.test(line)) {
      const hits = [...line.matchAll(FULL_PATH)];
      for (const m of hits) this.add(folderPath(line, m.index + m[1].length), m[2]);
      const heading = ENDS_IN_FOLDER.test(line);
      this.open = heading ? { path: folderPath(line, line.length), reach: TABLE_REACH } : null;
      return hits.length > 0;
    }
    if (!this.open) return false;
    if (ROOTED_PATH.test(line)) {
      this.open = null;
      return false;
    }
    const { path, reach } = this.open;
    const names = line.slice(0, reach).match(TABLE_FILE) ?? [];
    for (const name of names) this.add(path, name);
    const left = names.length ? TABLE_REACH : reach - line.length - 1;
    this.open = left > 0 ? { path, reach: left } : null;
    return names.length > 0;
  }

  /** The folders in first-seen order. */
  folders(): SavedPasswordFolder[] {
    return [...this.found.values()].map(({ path, files }) => ({ path, files: files.size }));
  }

  private add(path: string, file: string): void {
    const key = path.toLowerCase();
    const folder = this.found.get(key) ?? { path, files: new Set<string>() };
    folder.files.add(file.toLowerCase());
    this.found.set(key, folder);
  }
}
