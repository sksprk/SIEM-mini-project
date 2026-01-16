import { initDashboard } from './dashboard.js';
import { initAdmin } from './admin.js';

// Główny punkt wejścia aplikacji frontendowej
// Prosty router uruchamiający odpowiednie skrypty w zależności od podstrony

function main() {
    const path = window.location.pathname;

    if (path === '/' || path === '/index') {
        console.log("Inicjalizacja Dashboardu");
        initDashboard();
    } 
    else if (path === '/config') {
        console.log("Inicjalizacja Panelu Admina");
        initAdmin();
    }
}

main();