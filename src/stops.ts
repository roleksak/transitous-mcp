export interface StopMatch {
  type?: string;
  name?: string;
  id?: string;
  country?: string;
  modes?: string[];
}

/** Writes a stop name the way the Slovak feeds write it. */
export function feedName(query: string): string {
  return query
    .trim()
    .replace(/(?<!\p{L})zastávk[ae](?!\p{L})/giu, "zast.")
    .replace(/(?<!\p{L})hlavn[áa] stanic[ae](?!\p{L})/giu, "hl.st.")
    .replace(/(?<!\p{L})autobusov[áa] stanic[ae](?!\p{L})/giu, "aut.st.");
}

/** Lower case, no diacritics, no punctuation. */
export function normalize(text: string): string {
  return feedName(text)
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .replace(/\bzastavka\b/g, "zast")
    .trim();
}

function isRail(match: StopMatch): boolean {
  return (match.modes ?? []).some((mode) => mode.includes("RAIL") || mode === "LONG_DISTANCE");
}

/**
 * Picks the stop that the user most likely means. Every word of the query must
 * be in the name. An exact name wins, then Slovakia, then a railway station.
 * Returns undefined when no name fits, so that the tool can ask the user.
 */
export function chooseStop(query: string, matches: StopMatch[]): StopMatch | undefined {
  const wanted = normalize(query);
  const words = wanted.split(" ");
  const ranked = matches
    .filter((match) => match.id && match.name && (match.type ?? "STOP") === "STOP")
    .map((match, index) => {
      const name = normalize(match.name!);
      const nameWords = name.split(" ");
      const fits = words.every((word) => nameWords.some((candidate) => candidate.startsWith(word)));
      const score = (name === wanted ? 4 : 0) + (match.country === "SK" ? 2 : 0) + (isRail(match) ? 1 : 0);
      return { match, fits, score, index };
    })
    .filter((entry) => entry.fits)
    .sort((a, b) => b.score - a.score || a.index - b.index);
  return ranked[0]?.match;
}
