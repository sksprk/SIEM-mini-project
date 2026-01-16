/**
 * Helper do tworzenia elementów DOM bez użycia innerHTML
    Uniwersalna funkcja do tworzenia elementów HTML.
    Zastępuje wielolinijkowe tworzenie elementów (createElement, classList.add, appendChild).
    
    Parametry:
    - tag: nazwa znacznika (np. 'div', 'span')
    - classes: tablica klas CSS (np. ['btn', 'btn-primary'])
    - text: treść tekstowa elementu (wstawiana bezpiecznie jako textContent)
    - parent: opcjonalny węzeł-rodzic, do którego element zostanie od razu dodany
 */
export function createEl(tag, classes = [], text = '', parent = null) {
    const el = document.createElement(tag);
    if (classes.length > 0) {
        el.classList.add(...classes);
    }
    if (text) {
        el.textContent = text;
    }
    if (parent) {
        parent.appendChild(el);
    }
    return el;
}

export function clearContainer(container) {
    while (container.firstChild) {
        container.removeChild(container.firstChild);
    }
}