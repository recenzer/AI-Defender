// Reject ambiguous object keys after validating the JSON grammar.
export function parseStrictJson(text) {
  const value = JSON.parse(text);
  const scopes = [];
  const tokens = /"(?:[^"\\]|\\[\s\S])*"|[{}\[\]:,]|[^\s{}\[\]:,"]+/gu;
  for (const match of text.matchAll(tokens)) {
    const token = match[0];
    if (token === '{') {
      scopes.push(new Set());
    } else if (token === '[') {
      scopes.push(null);
    } else if (token === '}' || token === ']') {
      scopes.pop();
    } else if (token[0] === '"' && scopes.at(-1)) {
      let end = match.index + token.length;
      while (/[ \t\r\n]/u.test(text[end] ?? '')) end++;
      if (text[end] === ':') {
        const key = JSON.parse(token);
        const keys = scopes.at(-1);
        if (keys.has(key)) throw new SyntaxError('Duplicate JSON object key');
        keys.add(key);
      }
    }
  }
  return value;
}
