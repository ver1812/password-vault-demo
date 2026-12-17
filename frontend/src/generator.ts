export const groups = [
  { label: "Uppercase", chars: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
  { label: "Lowercase", chars: "abcdefghijklmnopqrstuvwxyz" },
  { label: "Numbers", chars: "0123456789" },
  { label: "Symbols", chars: Array.from({ length: 94 }, (_, i) => String.fromCharCode(i + 33)).filter(c => !/[a-z0-9]/i.test(c)).join("") },
];

export const defaults = { length: 24, enabled: groups.map(() => true), excludeSimilar: false };

export function generate(options: typeof defaults) {
  const { length, enabled, excludeSimilar } = options;
  const sets = groups.filter((_, i) => enabled[i]).map(({ chars }) =>
    excludeSimilar ? chars.replace(/[0Oo1Il|]/g, "") : chars);
  if (!sets.length || !Number.isInteger(length) || length < 12 || length > 128) {
    throw new Error("Invalid password options");
  }
  const alphabet = sets.join("");
  const limit = 256 - (256 % alphabet.length);
  const bytes = new Uint8Array(256);
  let offset = bytes.length;
  try {
    // Reject the incomplete final interval, then reject entire candidates
    // missing a group. Every accepted string has the same probability.
    for (let attempt = 0; attempt < 256; attempt++) {
      let password = "";
      for (let draws = 0; draws < 1024 && password.length < length; draws++) {
        if (offset === bytes.length) {
          crypto.getRandomValues(bytes);
          offset = 0;
        }
        const byte = bytes[offset++];
        if (byte < limit) password += alphabet[byte % alphabet.length];
      }
      if (password.length === length && sets.every(set => [...password].some(c => set.includes(c)))) {
        // Inclusion-exclusion counts the strings covering all selected groups.
        let count = 0n;
        for (let mask = 0; mask < 1 << sets.length; mask++) {
          let size = alphabet.length;
          let sign = 1n;
          sets.forEach((set, index) => {
            if (mask & (1 << index)) {
              size -= set.length;
              sign = -sign;
            }
          });
          count += sign * BigInt(size) ** BigInt(length);
        }
        return { password, bits: Math.log2(Number(count)) };
      }
    }
    throw new Error("Secure generation failed");
  } finally {
    bytes.fill(0);
  }
}
