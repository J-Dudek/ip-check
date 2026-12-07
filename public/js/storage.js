/* Mémoire du navigateur, tolérante : navigation privée ou stockage bloqué ne cassent rien. */

function read(area, key) {
  try {
    return globalThis[area].getItem(key)
  } catch {
    return null
  }
}

function write(area, key, value) {
  try {
    globalThis[area].setItem(key, value)
  } catch {
    // stockage indisponible : l'information est simplement perdue
  }
}

/** Dernière saisie, proposée à la visite suivante. */
export const loadLastInput = () => read('localStorage', 'ipcheck:last') || ''
export const saveLastInput = input => write('localStorage', 'ipcheck:last', input)

/** Jeton d'accès au proxy, gardé le temps de l'onglet seulement. */
export const loadToken = () => read('sessionStorage', 'ipcheck:tok') || ''
export const saveToken = token => write('sessionStorage', 'ipcheck:tok', token)

/** Statut des appels de la dernière analyse (sans les données), affiché sur la page Sources. */
export function loadLastRun() {
  try {
    return JSON.parse(read('sessionStorage', 'ipcheck:lastrun'))
  } catch {
    return null
  }
}
export const saveLastRun = run => write('sessionStorage', 'ipcheck:lastrun', JSON.stringify(run))
