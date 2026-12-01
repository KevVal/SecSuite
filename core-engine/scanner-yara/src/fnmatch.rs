//! Motifs façon `fnmatch` de Python (`*`, `?`, `[abc]`, `[a-z]`, `[!…]`), même sémantique que
//! `fnmatch.fnmatch` sous Windows : les deux côtés passent par `normcase` (minuscules, `/` → `\`) et
//! `*` traverse les séparateurs. Vérifié contre une table produite par Python (`tests/fixtures/fnmatch_cases.json`).

use crate::paths::normcase;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Star,
    Any,
    Lit(char),
    Class { negate: bool, ranges: Vec<(char, char)> },
}

fn compile(pat: &str) -> Vec<Tok> {
    let p: Vec<char> = pat.chars().collect();
    let (n, mut i, mut out) = (p.len(), 0usize, Vec::new());
    while i < n {
        let c = p[i];
        i += 1;
        match c {
            '*' => {
                if out.last() != Some(&Tok::Star) {
                    out.push(Tok::Star);
                }
            }
            '?' => out.push(Tok::Any),
            '[' => {
                // Comme fnmatch.translate : « ! » puis « ] » en tête font partie de l'ensemble
                let mut j = i;
                if j < n && p[j] == '!' {
                    j += 1;
                }
                if j < n && p[j] == ']' {
                    j += 1;
                }
                while j < n && p[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    out.push(Tok::Lit('['));
                    continue;
                }
                let mut body: &[char] = &p[i..j];
                i = j + 1;
                let negate = body.first() == Some(&'!');
                if negate {
                    body = &body[1..];
                }
                let mut ranges = Vec::new();
                let mut k = 0;
                while k < body.len() {
                    if k + 2 < body.len() && body[k + 1] == '-' {
                        if body[k] <= body[k + 2] {
                            ranges.push((body[k], body[k + 2]));   // plage inversée (z-a) : ignorée, comme Python
                        }
                        k += 3;
                    } else {
                        ranges.push((body[k], body[k]));
                        k += 1;
                    }
                }
                out.push(Tok::Class { negate, ranges });
            }
            other => out.push(Tok::Lit(other)),
        }
    }
    out
}

fn matches_tokens(toks: &[Tok], s: &[char]) -> bool {
    // Glob classique avec retour arrière sur la dernière étoile : O(n·m) au pire
    let (mut ti, mut si) = (0usize, 0usize);
    let (mut star, mut star_si) = (None::<usize>, 0usize);
    while si < s.len() {
        let ok = match toks.get(ti) {
            Some(Tok::Any) => true,
            Some(Tok::Lit(c)) => *c == s[si],
            Some(Tok::Class { negate, ranges }) => {
                let inside = ranges.iter().any(|(a, b)| *a <= s[si] && s[si] <= *b);
                inside != *negate
            }
            Some(Tok::Star) => {
                star = Some(ti);
                star_si = si;
                ti += 1;
                continue;
            }
            None => false,
        };
        if ok {
            ti += 1;
            si += 1;
        } else if let Some(st) = star {
            ti = st + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    toks[ti..].iter().all(|t| *t == Tok::Star)
}

/// `fnmatch.fnmatch(name, pattern)` (Windows : insensible à la casse, `/` ≡ `\`).
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let toks = compile(&normcase(pattern));
    let s: Vec<char> = normcase(name).chars().collect();
    matches_tokens(&toks, &s)
}
