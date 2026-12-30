/**
 * Minimal, zero-dependency YAML parser targeting the subset used by GitHub
 * Actions workflows and pnpm configuration files (mappings, sequences, scalars,
 * quoted strings, flow collections, comments, and block scalars).
 *
 * Rejects duplicate mapping keys so policy files cannot be shadowed.
 */

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "\\" && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && raw[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/u.test(raw[i - 1])) {
        return raw.slice(0, i).trimEnd();
      }
    }
  }
  return raw.trimEnd();
}

function splitTopLevel(input, delimiter) {
  const parts = [];
  let current = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === "\\" && inDouble) {
      current += ch + (input[i + 1] ?? "");
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && input[i + 1] === "'") {
        current += "''";
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "{" || ch === "[") depth += 1;
      else if (ch === "}" || ch === "]") depth -= 1;
      else if (ch === delimiter && depth === 0) {
        parts.push(current);
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (depth !== 0 || inSingle || inDouble) {
    throw new Error(`Malformed flow YAML collection: ${input}`);
  }
  parts.push(current);
  return parts;
}

function findMappingColon(text) {
  let inSingle = false;
  let inDouble = false;
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\" && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "{" || ch === "[") depth += 1;
      else if (ch === "}" || ch === "]") depth -= 1;
      else if (ch === ":" && depth === 0) {
        const next = text[i + 1];
        if (next === undefined || next === " " || next === "\t") {
          return i;
        }
      }
    }
  }
  return -1;
}

function unquoteDouble(str) {
  let out = "";
  for (let i = 1; i < str.length - 1; i += 1) {
    const ch = str[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = str[++i];
    if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "t") out += "\t";
    else if (next === '"') out += '"';
    else if (next === "\\") out += "\\";
    else if (next === "/") out += "/";
    else if (next === "0") out += "\0";
    else if (next === "u") {
      const hex = str.slice(i + 1, i + 5);
      if (!/^[0-9a-fA-F]{4}$/u.test(hex)) {
        throw new Error(`Invalid unicode escape in YAML string: \\u${hex}`);
      }
      out += String.fromCharCode(Number.parseInt(hex, 16));
      i += 4;
    } else {
      out += next ?? "";
    }
  }
  return out;
}

function unquoteKey(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return unquoteDouble(trimmed);
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replaceAll("''", "'");
  }
  return trimmed;
}

function parseScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "null" || trimmed === "~") return null;
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed.startsWith('"')) {
    if (!trimmed.endsWith('"') || trimmed.length < 2) {
      throw new Error(`Unterminated double-quoted YAML string: ${trimmed}`);
    }
    return unquoteDouble(trimmed);
  }
  if (trimmed.startsWith("'")) {
    if (!trimmed.endsWith("'") || trimmed.length < 2) {
      throw new Error(`Unterminated single-quoted YAML string: ${trimmed}`);
    }
    return trimmed.slice(1, -1).replaceAll("''", "'");
  }
  if (trimmed.startsWith("[")) {
    if (!trimmed.endsWith("]")) {
      throw new Error(`Unterminated YAML flow sequence: ${trimmed}`);
    }
    const inner = trimmed.slice(1, -1).trim();
    if (inner === "") return [];
    return splitTopLevel(inner, ",").map((item) => parseScalar(item));
  }
  if (trimmed.startsWith("{")) {
    if (!trimmed.endsWith("}")) {
      throw new Error(`Unterminated YAML flow mapping: ${trimmed}`);
    }
    const inner = trimmed.slice(1, -1).trim();
    if (inner === "") return {};
    const obj = Object.create(null);
    for (const part of splitTopLevel(inner, ",")) {
      const idx = findMappingColon(part);
      if (idx === -1) {
        throw new Error(`Malformed YAML flow mapping entry: ${part}`);
      }
      const key = unquoteKey(part.slice(0, idx));
      if (Object.hasOwn(obj, key)) {
        throw new Error(`Duplicate YAML mapping key: ${key}`);
      }
      obj[key] = parseScalar(part.slice(idx + 1));
    }
    return obj;
  }
  if (/^-?(?:0|[1-9]\d*)$/u.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isSafeInteger(num)) return num;
  }
  if (/^-?(?:0|[1-9]\d*)\.\d+$/u.test(trimmed)) {
    return Number(trimmed);
  }
  return trimmed;
}

function isBlockScalarHeader(value) {
  return /^[|>][+-]?\d*$/u.test(value.trim());
}

function tokenizeLines(text) {
  const rawLines = text.replace(/\r\n/gu, "\n").split("\n");
  const lines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    if (/^\s*$/u.test(raw)) {
      lines.push({ blank: true, indent: 0, text: "", raw, lineNo: i + 1 });
      continue;
    }
    const indentMatch = /^( *)/u.exec(raw);
    if (raw.includes("\t") && /^\s*\t/u.test(raw)) {
      throw new Error(`YAML line ${i + 1} uses tab indentation`);
    }
    const indent = indentMatch ? indentMatch[1].length : 0;
    const stripped = stripInlineComment(raw.slice(indent));
    if (stripped.trim() === "") {
      lines.push({ blank: true, indent, text: "", raw, lineNo: i + 1 });
      continue;
    }
    lines.push({ blank: false, indent, text: stripped, raw, lineNo: i + 1 });
  }
  return lines;
}

export function parseYaml(text) {
  if (typeof text !== "string") {
    throw new Error("YAML input must be a string");
  }
  const lines = tokenizeLines(text);
  let pos = 0;

  function skipBlanks() {
    while (pos < lines.length && lines[pos].blank) pos += 1;
  }

  function skipDocumentMarker() {
    skipBlanks();
    if (pos < lines.length && lines[pos].text === "---") {
      pos += 1;
      skipBlanks();
    }
  }

  function readBlockScalar(parentIndent, header) {
    const folded = header.startsWith(">");
    const chomp = header.includes("-") ? "strip" : header.includes("+") ? "keep" : "clip";
    const collected = [];
    let blockIndent = null;
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.blank) {
        collected.push("");
        pos += 1;
        continue;
      }
      if (line.indent <= parentIndent) break;
      if (blockIndent === null) blockIndent = line.indent;
      collected.push(line.raw.slice(Math.min(blockIndent, line.raw.length)));
      pos += 1;
    }
    while (collected.length > 0 && collected[collected.length - 1] === "" && chomp !== "keep") {
      collected.pop();
    }
    const joined = folded ? collected.join(" ") : collected.join("\n");
    if (chomp === "strip") return joined;
    return joined.length > 0 ? `${joined}\n` : "";
  }

  function parseBlock(minIndent) {
    skipBlanks();
    if (pos >= lines.length || lines[pos].indent < minIndent) {
      return null;
    }
    if (lines[pos].text === "..." ) {
      pos += 1;
      return null;
    }
    const lineIndent = lines[pos].indent;
    const isSequence = lines[pos].text === "-" || lines[pos].text.startsWith("- ");
    if (isSequence) {
      return parseSequence(lineIndent);
    }
    const colonIdx = findMappingColon(lines[pos].text);
    if (colonIdx !== -1) {
      return parseMapping(lineIndent);
    }
    const scalar = parseScalar(lines[pos].text);
    pos += 1;
    return scalar;
  }

  function parseSequence(seqIndent) {
    const items = [];
    while (pos < lines.length) {
      skipBlanks();
      if (pos >= lines.length) break;
      const line = lines[pos];
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new Error(`Unexpected indentation in YAML sequence at line ${line.lineNo}`);
      }
      if (!(line.text === "-" || line.text.startsWith("- "))) break;

      const rest = line.text.slice(1).trimStart();
      pos += 1;

      if (rest === "") {
        items.push(parseBlock(seqIndent + 1));
        continue;
      }

      if (isBlockScalarHeader(rest)) {
        items.push(readBlockScalar(seqIndent, rest));
        continue;
      }

      const colonIdx = findMappingColon(rest);
      if (colonIdx !== -1 && !rest.startsWith("{") && !rest.startsWith("[")) {
        const inlineIndent = line.indent + (line.text.length - rest.length);
        const obj = Object.create(null);
        const key = unquoteKey(rest.slice(0, colonIdx));
        const valText = rest.slice(colonIdx + 1).trim();
        if (valText === "") {
          obj[key] = parseBlock(inlineIndent + 1);
        } else if (isBlockScalarHeader(valText)) {
          obj[key] = readBlockScalar(inlineIndent, valText);
        } else {
          obj[key] = parseScalar(valText);
        }
        while (pos < lines.length) {
          skipBlanks();
          if (pos >= lines.length) break;
          const next = lines[pos];
          if (next.indent < inlineIndent) break;
          if (next.indent !== inlineIndent) {
            throw new Error(`Unexpected indentation in YAML sequence mapping at line ${next.lineNo}`);
          }
          if (next.text === "-" || next.text.startsWith("- ")) break;
          const nextColon = findMappingColon(next.text);
          if (nextColon === -1) {
            throw new Error(`Expected mapping entry in YAML at line ${next.lineNo}`);
          }
          const nextKey = unquoteKey(next.text.slice(0, nextColon));
          if (Object.hasOwn(obj, nextKey)) {
            throw new Error(`Duplicate YAML mapping key: ${nextKey}`);
          }
          const nextVal = next.text.slice(nextColon + 1).trim();
          pos += 1;
          if (nextVal === "") {
            obj[nextKey] = parseBlock(inlineIndent + 1);
          } else if (isBlockScalarHeader(nextVal)) {
            obj[nextKey] = readBlockScalar(inlineIndent, nextVal);
          } else {
            obj[nextKey] = parseScalar(nextVal);
          }
        }
        items.push(obj);
        continue;
      }

      items.push(parseScalar(rest));
    }
    return items;
  }

  function parseMapping(mapIndent) {
    const obj = Object.create(null);
    while (pos < lines.length) {
      skipBlanks();
      if (pos >= lines.length) break;
      const line = lines[pos];
      if (line.text === "...") break;
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new Error(`Unexpected indentation in YAML mapping at line ${line.lineNo}`);
      }
      const colonIdx = findMappingColon(line.text);
      if (colonIdx === -1) {
        throw new Error(`Expected mapping entry in YAML at line ${line.lineNo}: ${line.text}`);
      }
      const key = unquoteKey(line.text.slice(0, colonIdx));
      if (Object.hasOwn(obj, key)) {
        throw new Error(`Duplicate YAML mapping key: ${key}`);
      }
      const valText = line.text.slice(colonIdx + 1).trim();
      pos += 1;
      if (valText === "") {
        obj[key] = parseBlock(mapIndent + 1);
      } else if (isBlockScalarHeader(valText)) {
        obj[key] = readBlockScalar(mapIndent, valText);
      } else {
        obj[key] = parseScalar(valText);
      }
    }
    return obj;
  }

  skipDocumentMarker();
  if (pos >= lines.length) return null;
  const result = parseBlock(0);
  skipBlanks();
  if (pos < lines.length && lines[pos].text === "...") {
    pos += 1;
    skipBlanks();
    if (pos < lines.length) {
      throw new Error(
        `Multi-document YAML is not supported (unexpected token after "..." at line ${lines[pos].lineNo})`,
      );
    }
  } else if (pos < lines.length) {
    throw new Error(
      `Unexpected trailing YAML content at line ${lines[pos].lineNo}: ${lines[pos].text}`,
    );
  }
  return result;
}
