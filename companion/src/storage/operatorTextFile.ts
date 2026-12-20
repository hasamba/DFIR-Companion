import { constants } from "node:fs";
import { open, stat } from "node:fs/promises";
import { FileTooLargeError, grewDuringRead, readHandleBounded } from "./boundedRead.js";

/**
 * Read a whole text file from a path the operator typed (#3955): POST /kev/import-file,
 * POST /nsrl/import-file and DFIR_NSRL_FILE. Reading an operator-named path is the design, so
 * there is no deny-list here — only two checks that a plain readFile skipped. A device such as
 * /dev/zero has no end, so readFile ran until the engine's string limit and answered 500 after a
 * long stall. And a file over the caller's cap is refused before a byte of it is read.
 *
 * The path is stat'ed before the open because opening a FIFO with no writer blocks; O_NONBLOCK
 * (where the platform has it) covers a FIFO swapped in after that stat. The open handle is then
 * judged again, and the read is bounded on that same handle.
 */
export class OperatorFileRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OperatorFileRefusedError";
  }
}

const NOT_A_FILE = "refused: that path is not a regular file";
const NONBLOCK = (constants as Record<string, number | undefined>).O_NONBLOCK ?? 0;

const tooLarge = (size: number, maxBytes: number) =>
  new OperatorFileRefusedError(`refused: the file is ${size} bytes, over the ${maxBytes}-byte limit`);

export async function readOperatorTextFile(path: string, maxBytes: number): Promise<string> {
  const before = await stat(path);
  if (!before.isFile()) throw new OperatorFileRefusedError(NOT_A_FILE);
  if (before.size > maxBytes) throw tooLarge(before.size, maxBytes);
  const handle = await open(path, constants.O_RDONLY | NONBLOCK);
  try {
    if (!(await handle.stat()).isFile()) throw new OperatorFileRefusedError(NOT_A_FILE);
    return (await readHandleBounded(handle, maxBytes)).toString("utf8");
  } catch (err) {
    if (!(err instanceof FileTooLargeError)) throw err;
    throw grewDuringRead(err)
      ? new OperatorFileRefusedError("refused: the file changed while it was being read — try again")
      : tooLarge(err.size, maxBytes);
  } finally {
    await handle.close();
  }
}
