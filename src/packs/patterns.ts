export const id = '[1-9][0-9]{0,15}';
export const uuid = '[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}';
export const snapshotId = `(?:${id}|${uuid})`;
export const fingerprint = '(?:[a-fA-F0-9]{2}:){15}[a-fA-F0-9]{2}';
