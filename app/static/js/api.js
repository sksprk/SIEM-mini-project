/**
 * Wrapper na Fetch API do komunikacji z backendem Flask
 */

// --- HOSTS (GOTOWE - WZÓR) ---
export async function fetchHosts() {
    // Pobiera listę wszystkich monitorowanych hostów
    const res = await fetch('/api/hosts');
    return await res.json();
}
export async function createHost(data) {
    // Dodaje nowego hosta
    const res = await fetch('/api/hosts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    if(!res.ok) throw new Error((await res.json()).error);
    return await res.json();
}
export async function updateHost(id, data) {
    // Aktualizuje dane hosta o podanym ID
    const res = await fetch(`/api/hosts/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    if(!res.ok) throw new Error('Błąd edycji hosta');
    return await res.json();
}
export async function removeHost(id) {
    // Usuwa hosta
    await fetch(`/api/hosts/${id}`, { method: 'DELETE' });
}

// --- MONITORING / LOGI (GOTOWE) ---
export async function checkHostStatus(id, osType) {
    // Sprawdza stan zasobów hosta (RAM, CPU, Disk).
    // Wybiera odpowiedni endpoint w zależności od systemu operacyjnego
    const endpoint = (osType === 'LINUX') 
        ? `/api/hosts/${id}/ssh-info` 
        : `/api/hosts/${id}/windows-info`;
        
    const res = await fetch(endpoint);
    if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}

export async function triggerLogFetch(hostId) {
    // Wymusza ręczne pobranie logów ze zdalnego hosta i uruchamia analizę SIEM
    const res = await fetch(`/api/hosts/${hostId}/logs`, {
        method: 'POST'
    });
    if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || 'Błąd pobierania logów');
    }
    return await res.json();
}

// KOMUNIKACJA FRONTEND-BACKEND


export async function fetchIPs() {
    // Pobiera listę adresów IP z rejestru Threat Intel
    const res = await fetch('/api/ips');
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}

export async function createIP(data) {
    // Ręcznie dodaje adres IP do rejestru
    const res = await fetch('/api/ips', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}

export async function updateIP(id, data) {
    // Aktualizuje status adresu IP
    const res = await fetch(`/api/ips/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}

export async function removeIP(id) {
    // Usuwa adres IP z rejestru
    const res = await fetch(`/api/ips/${id}`, { method: 'DELETE' });
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}

export async function fetchAlerts() {
    // Pobiera listę ostatnich alertów bezpieczeństwa
    const res = await fetch('/api/alerts');
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Błąd HTTP ${res.status}`);
    }
    return await res.json();
}
