// Hunt Workbench query completion: the word at the caret and the edit a suggestion pick makes.
// Pure helpers, no DOM, so the unit tests import them directly.

export function currentWord(text, cursor) {
  const before = text.slice(0, cursor);
  const match = /([A-Za-z0-9_.-]*)$/.exec(before);
  return match ? match[1] : "";
}

// A neighbour a pick would merge into one token with: a word character, a quote or a $parameter.
// Whitespace, brackets and operators (`>=`, `|`, ...) already separate tokens.
const GLUING_CHAR = /^[A-Za-z0-9_.\-"'$]$/;

// The text edit a suggestion pick makes (#3810). With the caret inside a word the whole word is
// replaced, not just its head (`sev|erity` + severity -> severity). A pick never glues onto its
// neighbours: a space goes in on whichever side touches a GLUING_CHAR. With the caret at the
// start of a word (the default query before the analyst clicks the box) the pick is inserted.
export function completionEdit(text, cursor, value) {
  const word = currentWord(text, cursor);
  const start = cursor - word.length;
  const tail = word ? /^[A-Za-z0-9_.-]*/.exec(text.slice(cursor))[0] : "";
  const end = cursor + tail.length;
  const before = start > 0 ? text[start - 1] : "";
  const after = end < text.length ? text[end] : "";
  const prefix = GLUING_CHAR.test(before) ? " " : "";
  const suffix = GLUING_CHAR.test(after) ? " " : "";
  return { start, end, insert: `${prefix}${value}${suffix}` };
}
