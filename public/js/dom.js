/* Petits outils DOM partagés par les deux pages. */

export const $ = selector => document.querySelector(selector)
export const $$ = selector => document.querySelectorAll(selector)

/** Crée un élément ; le texte passe par textContent, jamais interprété comme HTML. */
export function el(tag, className, text) {
  const element = document.createElement(tag)
  if (className) element.className = className
  if (text !== undefined) element.textContent = text
  return element
}

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
export const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ENTITIES[char])

/** Fragment HTML déjà sûr, produit par html``. */
class SafeHtml {
  constructor(markup) { this.markup = markup }
  toString() { return this.markup }
}

/**
 * Gabarit HTML qui échappe chaque valeur insérée : seules les valeurs issues de html`` passent telles quelles.
 * Les tableaux sont concaténés ; undefined, null et false n'affichent rien.
 */
export function html(strings, ...values) {
  return new SafeHtml(strings.reduce((markup, text, i) => markup + text + (i < values.length ? render(values[i]) : ''), ''))
}

function render(value) {
  if (value instanceof SafeHtml) return value.markup
  if (Array.isArray(value)) return value.map(render).join('')
  if (value === undefined || value === null || value === false) return ''
  return escapeHtml(value)
}
