/** "Example tab manager" becomes "Tab manager". */
export const shortName = (name: string) => name.replace(/^Example (.)/, (_, c: string) => c.toUpperCase());
