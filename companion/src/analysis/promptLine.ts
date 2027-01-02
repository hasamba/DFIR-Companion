// The prompt blocks are line-oriented: one entry, one line, under a heading the model trusts. A line
// break inside an event's, an analyst's or a feed's text would write a second entry, a heading or an
// instruction. Every block passes each composed entry through here.

/** Every character a reader treats as ending a line. Tabs and other spacing are left as written. */
const LINE_BREAKS = /[\n\u000B\u000C\r\u001C-\u001E\u0085\u2028\u2029]+/g;

/** The same text on one line: nothing is cut, and only line breaks become a space. */
export function promptLine(text: string): string {
  return text.replace(LINE_BREAKS, " ");
}
