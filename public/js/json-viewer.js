/* Explorateur JSON : arbre repliable, choix de la partie affichée, recherche.
   Construit en DOM avec textContent : aucune donnée n'est jamais interprétée comme HTML. */
import { el } from './dom.js'

const MAX_MATCHES = 300
const MAX_EXPAND_DEPTH = 12
const SMALL_BRANCH_NODES = 60

const pathId = path => JSON.stringify(path)
const isBranch = value => value !== null && typeof value === 'object'
/** Enfants [clé, valeur] ; les index de tableau restent des nombres, pour des chemins stables. */
const childrenOf = value => (Array.isArray(value) ? value.map((item, index) => [index, item]) : Object.entries(value))
const valueAt = (root, path) => path.reduce((value, key) => value?.[key], root)

function nodeCount(value) {
  if (!isBranch(value)) return 1
  return childrenOf(value).reduce((count, [, child]) => count + nodeCount(child), 1)
}

const punctuation = text => el('span', 'json-punct', text)
const LEAF_CLASSES = { string: 'json-string', number: 'json-number' }

function keyLabel(key) {
  const fragment = document.createDocumentFragment()
  if (key !== null) fragment.append(el('span', 'json-key', JSON.stringify(key)), punctuation(': '))
  return fragment
}

function leaf(key, value, path, trailingComma) {
  const line = el('div', 'json-leaf')
  line.dataset.path = pathId(path)
  line.append(keyLabel(key), el('span', LEAF_CLASSES[typeof value] || 'json-literal', value === undefined ? 'null' : JSON.stringify(value)))
  if (trailingComma) line.append(punctuation(','))
  return line
}

/** Chemins dont la clé ou la valeur contient la recherche. */
function findPaths(root, rootPath, query) {
  const found = []
  const visit = (value, path, key) => {
    if (found.length >= MAX_MATCHES) return
    const keyMatches = key !== null && String(key).toLowerCase().includes(query)
    if (isBranch(value)) {
      if (keyMatches) found.push(path)
      const isArray = Array.isArray(value)
      for (const [childKey, child] of childrenOf(value)) visit(child, [...path, childKey], isArray ? null : childKey)
    } else if (keyMatches || String(value).toLowerCase().includes(query)) {
      found.push(path)
    }
  }
  visit(root, rootPath, null)
  return found
}

export class JsonViewer {
  #data = null
  #scope = []
  #openState = new Map()
  #matches = []
  #current = -1

  /**
   * @param {object} elements arbre, boutons de partie, champ de recherche et compteur de résultats
   * @param {(data: object) => [label: string, path: (string|number)[], failed?: boolean][]} scopesOf parties proposées
   */
  constructor({ tree, scopes, search, hits }, scopesOf) {
    this.tree = tree
    this.scopes = scopes
    this.searchInput = search
    this.hits = hits
    this.scopesOf = scopesOf
  }

  get data() { return this.#data }

  /** Partie actuellement affichée. */
  get visible() { return valueAt(this.#data, this.#scope) }

  /** Nouvelle analyse : partie, dépliage et recherche reviennent à leur état initial. */
  reset() {
    this.#scope = []
    this.#openState = new Map()
    this.searchInput.value = ''
  }

  show(data) {
    this.#data = data
    if (this.#scope.length && this.visible === undefined) this.#scope = []
    this.#renderScopes()
    this.#renderTree()
  }

  expandAll() { this.#setAllOpen(true) }
  collapseAll() { this.#setAllOpen(false) }

  /** Recherche dans les données, puis ouvre les ancêtres des résultats et les surligne. */
  search({ jump = true } = {}) {
    const query = this.searchInput.value.trim().toLowerCase()
    for (const line of this.tree.querySelectorAll('.is-match')) line.classList.remove('is-match', 'is-current')
    this.#matches = []
    this.#current = -1
    if (!query) {
      this.hits.textContent = ''
      return
    }
    const found = findPaths(this.visible, this.#scope, query)
    if (this.#openAncestors(found)) this.#drawTree()
    for (const path of found) {
      const line = this.tree.querySelector(`[data-path="${CSS.escape(pathId(path))}"]`)
      if (!line) continue
      line.classList.add('is-match')
      this.#matches.push(line)
    }
    const count = found.length >= MAX_MATCHES ? `${MAX_MATCHES}+` : found.length
    this.hits.textContent = found.length ? `${count} résultat${found.length > 1 ? 's' : ''}` : 'aucun résultat'
    if (jump) this.next()
  }

  /** Passe au résultat suivant (ou précédent) et le centre à l'écran. */
  next(direction = 1) {
    const total = this.#matches.length
    if (!total) return
    this.#matches[this.#current]?.classList.remove('is-current')
    this.#current = this.#current < 0 && direction < 0 ? total - 1 : (this.#current + direction + total) % total
    const line = this.#matches[this.#current]
    line.classList.add('is-current')
    line.scrollIntoView({ block: 'center' })
    this.hits.textContent = `${this.#current + 1} / ${total}`
  }

  #renderScopes() {
    if (!this.#data) return
    const selected = pathId(this.#scope)
    this.scopes.replaceChildren(...this.scopesOf(this.#data).map(([label, path, failed]) => {
      const button = el('button', failed ? 'is-failed' : '', label)
      button.type = 'button'
      button.setAttribute('aria-pressed', String(pathId(path) === selected))
      button.addEventListener('click', () => this.#selectScope(path))
      return button
    }))
  }

  #selectScope(path) {
    this.#scope = path
    this.#renderScopes()
    this.#renderTree()
    this.tree.scrollTop = 0
  }

  #renderTree() {
    this.#drawTree()
    if (this.searchInput.value.trim()) this.search({ jump: false })
  }

  /** Redessine l'arbre en gardant la position de défilement. */
  #drawTree() {
    const value = this.visible
    const scrollTop = this.tree.scrollTop
    this.tree.replaceChildren(value === undefined ? el('p', 'muted', 'Rien à afficher.') : this.#node(null, value, this.#scope, false))
    this.tree.scrollTop = scrollTop
  }

  #setAllOpen(open) {
    const walk = (value, path, depth) => {
      if (!isBranch(value) || depth > MAX_EXPAND_DEPTH) return
      this.#openState.set(pathId(path), open)
      for (const [key, child] of childrenOf(value)) walk(child, [...path, key], depth + 1)
    }
    walk(this.visible, this.#scope, 0)
    if (!open) this.#openState.set(pathId(this.#scope), true) // la racine affichée reste ouverte
    this.#renderTree()
  }

  #openAncestors(paths) {
    let changed = false
    for (const path of paths) {
      for (let depth = this.#scope.length; depth < path.length; depth++) {
        const id = pathId(path.slice(0, depth))
        if (this.#openState.get(id) === true) continue
        this.#openState.set(id, true)
        changed = true
      }
    }
    return changed
  }

  /** Ouvert d'emblée : les deux premiers niveaux, et le troisième s'il est petit. */
  #isOpenByDefault(path, value) {
    const depth = path.length - this.#scope.length
    return depth < 2 || (depth < 3 && nodeCount(value) <= SMALL_BRANCH_NODES)
  }

  #node(key, value, path, trailingComma) {
    const children = isBranch(value) ? childrenOf(value) : []
    if (!children.length) return leaf(key, value, path, trailingComma)

    const isArray = Array.isArray(value)
    const [opening, closing] = isArray ? ['[', ']'] : ['{', '}']
    const size = `${children.length} ${isArray ? 'élément' : 'clé'}${children.length > 1 ? 's' : ''} ${closing}`
    const id = pathId(path)

    const details = el('details')
    details.dataset.path = id
    const summary = el('summary')
    summary.append(keyLabel(key), punctuation(opening), el('span', 'json-size', size))
    details.append(summary)

    // les enfants ne sont construits qu'à la première ouverture
    let filled = false
    const fill = () => {
      if (filled) return
      filled = true
      const list = el('div', 'json-children')
      children.forEach(([childKey, child], index) =>
        list.append(this.#node(isArray ? null : childKey, child, [...path, childKey], index < children.length - 1)))
      details.append(list, el('div', 'json-close', closing + (trailingComma ? ',' : '')))
    }

    if (this.#openState.get(id) ?? this.#isOpenByDefault(path, value)) {
      fill()
      details.open = true
    }
    details.addEventListener('toggle', () => {
      if (details.open) fill()
      this.#openState.set(id, details.open)
    })
    return details
  }
}
