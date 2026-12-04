import { paint, type Style } from "./term.js";

const ART = [
  "#   #  ###  ####   #####  ####    ###   #####   ####  #   #",
  "#   #   #   #   #  #      #   #  #   #    #    #      #   #",
  "#   #   #   ####   ####   ####   #####    #    #      #####",
  " # #    #   #   #  #      #      #   #    #    #      #   #",
  "  #    ###  ####   #####  #      #   #    #     ####  #   #",
];

const AUTHOR = "by: waleedayyaz07";

/** The program name in block letters with the author line underneath. Plain ASCII so every terminal draws it. */
export function banner(st: Style): string {
  const pad = " ".repeat(Math.max(0, 59 - AUTHOR.length));
  return [...ART.map((l) => paint(l, "cyan", st)), pad + paint(AUTHOR, "gray", st)].join("\n");
}
