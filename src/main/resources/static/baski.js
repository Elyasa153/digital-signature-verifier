// Güvenlik baskısı desenleri: guilloche rozet, örgü şerit, sonuç mühürleri ve UV lamba.
(() => {
    const NS = 'http://www.w3.org/2000/svg';
    const TAM = Math.PI * 2;

    const el = (ad, oz = {}) => {
        const e = document.createElementNS(NS, ad);
        for (const [k, v] of Object.entries(oz)) e.setAttribute(k, v);
        return e;
    };

    // r(t) = R + a·sin(n·t + faz) + küçük üst harmonik; katmanlar faz kaydırılarak örülür.
    function rozet(g, cx, cy, R, a, n, katman, adim = 900) {
        for (let k = 0; k < katman; k++) {
            const faz = (k / katman) * TAM / n;
            let d = '';
            for (let i = 0; i <= adim; i++) {
                const t = (i / adim) * TAM;
                const r = R + a * Math.sin(n * t + faz) + a * 0.3 * Math.sin(3 * n * t - 2 * faz);
                d += (i ? 'L' : 'M') + (cx + r * Math.cos(t)).toFixed(2) + ' ' + (cy + r * Math.sin(t)).toFixed(2);
            }
            g.appendChild(el('path', {d}));
        }
    }

    // Yatay örgü: genliği ve fazı kayan sinüs demeti.
    function serit(g, w, y, a, dalga, katman) {
        for (let k = 0; k < katman; k++) {
            const faz = (k / katman) * TAM;
            let d = '';
            for (let x = 0; x <= w; x += 2) {
                const t = (x / dalga) * TAM;
                const yy = y + a * Math.sin(t + faz) * (0.7 + 0.3 * Math.cos(t / 5 + faz));
                d += (x ? 'L' : 'M') + x + ' ' + yy.toFixed(2);
            }
            g.appendChild(el('path', {d}));
        }
    }

    function muhurRozeti(g) {
        rozet(g, 100, 100, 78, 11, 20, 7);
        rozet(g, 100, 100, 50, 7, 14, 5);
        rozet(g, 100, 100, 24, 4, 9, 4, 500);
    }

    const ciziciler = {
        rozet(svg) {
            svg.setAttribute('viewBox', '0 0 200 200');
            const g = el('g');
            muhurRozeti(g);
            svg.appendChild(g);
        },

        serit(svg) {
            const w = 1200, h = 40;
            svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
            svg.setAttribute('preserveAspectRatio', 'none');
            const g = el('g');
            serit(g, w, h / 2, 13, 90, 6);
            svg.appendChild(g);
        },

        zemin(svg) {
            const w = 600, h = 340;
            svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
            svg.setAttribute('preserveAspectRatio', 'xMidYMid slice');
            const g = el('g');
            rozet(g, 520, 250, 150, 22, 26, 9, 1400);
            rozet(g, 520, 250, 96, 14, 18, 7);
            serit(g, w, 22, 10, 60, 5);
            serit(g, w, h - 22, 10, 60, 5);
            svg.appendChild(g);
        },

        // Beş sonuç, beş baskı hâli.
        muhur(svg) {
            svg.setAttribute('viewBox', '0 0 200 200');
            const hal = svg.dataset.hal;
            const kimlik = 'm' + Math.random().toString(36).slice(2, 8);
            const defs = el('defs');
            svg.appendChild(defs);

            if (hal === 'imzasiz') {
                svg.appendChild(el('circle', {cx: 100, cy: 100, r: 86, class: 'bos-cember'}));
                svg.appendChild(el('circle', {cx: 100, cy: 100, r: 52, class: 'bos-cember'}));
                return;
            }

            const g = el('g', {class: 'desen'});
            muhurRozeti(g);

            if (hal === 'degismis') {
                // Kama kesilip kaydırılır: desen sürekliliği kırılır.
                const kama = 'M100 100 L196 58 A104 104 0 0 1 178 172 Z';
                const kes = el('clipPath', {id: kimlik + 'k'});
                kes.appendChild(el('path', {d: kama}));
                const maske = el('mask', {id: kimlik + 'm'});
                maske.appendChild(el('rect', {width: 200, height: 200, fill: '#fff'}));
                maske.appendChild(el('path', {d: kama, fill: '#000'}));
                defs.append(kes, maske);
                g.setAttribute('mask', `url(#${kimlik}m)`);
                svg.appendChild(g);
                const kopya = g.cloneNode(true);
                kopya.removeAttribute('mask');
                const kaydir = el('g', {'clip-path': `url(#${kimlik}k)`});
                const ic = el('g', {transform: 'translate(20 -16) rotate(9 100 100)'});
                ic.appendChild(kopya);
                kaydir.appendChild(ic);
                svg.appendChild(kaydir);
                svg.appendChild(el('path', {d: 'M100 100 L196 58 M100 100 L178 172', class: 'yirtik'}));
                return;
            }

            svg.appendChild(g);

            if (hal === 'iptal') {
                const delik = el('g', {class: 'delgi', transform: 'rotate(-14 100 100)'});
                for (let sira = 0; sira < 3; sira++) {
                    for (let x = 14; x <= 186; x += 11) {
                        delik.appendChild(el('circle', {cx: x + (sira % 2) * 5.5, cy: 86 + sira * 11, r: 3.4}));
                    }
                }
                svg.appendChild(delik);
            }
            if (hal === 'gecerli') {
                const hol = el('circle', {cx: 100, cy: 100, r: 15, class: 'hologram-nokta'});
                svg.appendChild(hol);
            }
        }
    };

    function ciz(svg) {
        const tur = svg.dataset.guilloche;
        if (!ciziciler[tur] || svg.dataset.cizildi) return;
        ciziciler[tur](svg);
        svg.dataset.cizildi = '1';
        if (svg.classList.contains('canli')) {
            svg.querySelectorAll('.desen path, :scope > g:not(.delgi) path').forEach(p => {
                p.style.setProperty('--uzunluk', Math.ceil(p.getTotalLength()));
            });
            requestAnimationFrame(() => svg.classList.add('ciziliyor'));
        }
    }

    document.querySelectorAll('svg[data-guilloche]').forEach(ciz);

    // UV lamba: imleç altında görünmeyen işaret açığa çıkar.
    document.querySelectorAll('.uv').forEach(alan => {
        const konum = (x, y) => {
            const r = alan.getBoundingClientRect();
            alan.style.setProperty('--x', (x - r.left) + 'px');
            alan.style.setProperty('--y', (y - r.top) + 'px');
        };
        alan.addEventListener('pointermove', e => {
            if (e.pointerType === 'mouse') konum(e.clientX, e.clientY);
        });
        alan.addEventListener('pointerenter', e => {
            if (e.pointerType === 'mouse') alan.classList.add('acik');
        });
        alan.addEventListener('pointerleave', e => {
            if (e.pointerType === 'mouse') alan.classList.remove('acik');
        });
        alan.addEventListener('click', e => {
            konum(e.clientX, e.clientY);
            alan.classList.toggle('acik');
        });
        alan.addEventListener('keydown', e => {
            if (e.key !== 'Enter' && e.key !== ' ') return;
            e.preventDefault();
            const r = alan.getBoundingClientRect();
            konum(r.left + r.width * 0.7, r.top + r.height / 2);
            alan.classList.toggle('acik');
        });
    });
})();
