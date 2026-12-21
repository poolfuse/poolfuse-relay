/**
 * A small, provider-free XML decoder for packs that speak an XML API.
 *
 * The relay interpreter reads JSON pointers, so an XML answer is decoded into the same
 * document shape: element names become keys, repeated elements become arrays, and text
 * becomes a string. Element names that a pack declares as lists are always arrays, so a
 * list with one entry has the same pointer as a list with many. No provider vocabulary
 * lives here.
 */

export type XmlNode = {
  name: string;
  attributes: Record<string, string>;
  text: string;
  children: XmlNode[];
};

const maxDepth = 32;
const maxDocumentBytes = 8 * 1024 * 1024;

/**
 * Decode the five standard entities and numeric character references. A bare `&` that
 * does not form a known reference is kept as text: provider XML in the wild contains it,
 * and refusing would turn a readable answer into a transport error. Markup declarations
 * are still refused outright by `parseXml`.
 */
function decodeText(value: string) {
  return value.replace(/&(#x?[0-9a-fA-F]+|[A-Za-z]+);/g, (entity, name: string) => {
    switch (name) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
    }
    if (!/^#(?:[0-9]+|x[0-9a-fA-F]+)$/.test(name)) return entity;
    const number = Number(name.replace(/^#x/, '0x').replace(/^#/, ''));
    if (!Number.isInteger(number) || number <= 0 || number > 0x10ffff) return entity;
    return String.fromCodePoint(number);
  });
}

/** Parse one document into a tree. DTDs, duplicate roots and malformed markup are refused. */
export function parseXml(body: string): XmlNode {
  if (body.length > maxDocumentBytes) throw new Error('XML document too large');
  if (/<!/.test(body)) throw new Error('XML markup declarations are not accepted');
  const document: XmlNode = { name: '', attributes: {}, text: '', children: [] };
  const stack = [document];
  const xml = body.replace(/^\uFEFF?<\?xml [^<>]+\?>/, '');
  const tokens =
    /<\/?[A-Za-z][\w.:-]*(?:\s+[\w:.-]+=(?:"[^"<]*"|'[^'<]*'))*\s*\/?>|[^<]+/gy;
  let offset = 0;
  while (offset < xml.length) {
    tokens.lastIndex = offset;
    const match = tokens.exec(xml);
    if (!match) throw new Error('Invalid XML');
    const token = match[0];
    const current = stack[stack.length - 1]!;
    if (token.startsWith('</')) {
      if (token.slice(2, -1).trim() !== current.name) throw new Error('Invalid XML close');
      stack.pop();
    } else if (token.startsWith('<')) {
      const name = /^<([\w.:-]+)/.exec(token)![1]!;
      const attributes: Record<string, string> = {};
      for (const attribute of token.matchAll(/([\w:.-]+)=(?:"([^"<]*)"|'([^'<]*)')/g))
        attributes[attribute[1]!] = decodeText(attribute[2] ?? attribute[3] ?? '');
      const node: XmlNode = { name, attributes, text: '', children: [] };
      current.children.push(node);
      if (!token.endsWith('/>')) stack.push(node);
      if (stack.length > maxDepth) throw new Error('XML nesting exceeds limit');
    } else {
      current.text += decodeText(token);
    }
    offset = tokens.lastIndex;
  }
  if (stack.length !== 1 || document.children.length !== 1 || document.text.trim())
    throw new Error('Invalid XML document');
  return document.children[0]!;
}

function toJson(node: XmlNode, lists: ReadonlySet<string>): unknown {
  const group = new Map<string, XmlNode[]>();
  for (const child of node.children) {
    const rows = group.get(child.name);
    if (rows) rows.push(child);
    else group.set(child.name, [child]);
  }
  if (group.size === 0 && Object.keys(node.attributes).length === 0) return node.text.trim();
  const value: Record<string, unknown> = {};
  for (const [name, rows] of group) {
    const decoded = rows.map((row) => toJson(row, lists));
    value[name] = lists.has(name) || rows.length > 1 ? decoded : decoded[0];
  }
  for (const [name, attribute] of Object.entries(node.attributes)) value['@' + name] = attribute;
  if (node.text.trim() !== '') value['#text'] = node.text.trim();
  return value;
}

/** Decode a document into JSON, root element included, as `{ [root]: content }`. */
export function xmlToJson(body: string, lists: readonly string[] = []): unknown {
  const root = parseXml(body);
  return { [root.name]: toJson(root, new Set(lists)) };
}
