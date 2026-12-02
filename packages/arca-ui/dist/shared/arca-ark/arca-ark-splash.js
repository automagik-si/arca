/* Page B splash. Plays the mirrored arrival and departure, then settles the
   horizontal logo into the page using the same flight engine. */
(function () {
  'use strict';

  function run() {
    const layer = document.querySelector('[data-ark-splash]');
    const flight = window.ArcaArkFlight;
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    if (!layer || !flight || motion.matches) return Promise.resolve();

    const root = document.documentElement;
    const skipButton = layer.querySelector('button');
    layer.hidden = false;
    root.classList.add('ark-splash-on');

    let player;
    try {
      player = flight.mount(layer.querySelector('canvas'), { scene: 'splash', comp: 'ark', fill: true });
    } catch {
      layer.hidden = true;
      root.classList.remove('ark-splash-on');
      return Promise.resolve();
    }

    return new Promise((resolve) => {
      let timer;
      let fade;
      let finishFade;
      let settleHome;

      function finish() {
        window.clearTimeout(timer);
        window.clearTimeout(fade);
        window.clearTimeout(finishFade);
        window.removeEventListener('keydown', skip, true);
        motion.removeEventListener('change', reduce);
        layer.removeEventListener('click', skip);
        player.destroy();
        layer.hidden = true;
        layer.classList.remove('is-leaving');
        root.classList.remove('ark-splash-on');
        resolve();
      }

      function skip(event) {
        event.preventDefault();
        settleHome?.();
        finish();
      }

      function reduce() {
        if (motion.matches) {
          settleHome?.();
          finish();
        }
      }

      function arrive() {
        const home = document.querySelector('[data-ark-splash-home]');
        if (!home) return;
        const position = home.getBoundingClientRect();
        if (!(position.width > 0 && position.bottom > 0 && position.top < window.innerHeight)) return;
        const box = flight.rest('beside');
        const scale = position.width / box.w;
        const canvas = document.createElement('canvas');
        canvas.className = 'ark-splash-home';
        canvas.setAttribute('aria-hidden', 'true');
        canvas.style.width = Math.ceil(position.right + 24) + 'px';
        canvas.style.height = Math.ceil(position.bottom + 24) + 'px';
        canvas.style.color = getComputedStyle(home).color;
        document.body.append(canvas);

        let arrival;
        try {
          arrival = flight.mount(canvas, {
            scene: 'home', comp: 'beside', scale, sky: false,
            ox: position.left - box.x * scale, oy: position.top - box.y * scale,
          });
        } catch {
          canvas.remove();
          return;
        }

        // Settle before interaction can move the wizard underneath the canvas.
        const settleEvents = ['scroll', 'resize', 'pointerdown', 'keydown'];
        const settle = () => {
          window.clearTimeout(arrivalTimer);
          for (const event of settleEvents) window.removeEventListener(event, settle, true);
          motion.removeEventListener('change', settle);
          arrival.destroy();
          canvas.remove();
          home.style.visibility = '';
          settleHome = undefined;
        };
        const arrivalTimer = window.setTimeout(settle, arrival.duration * 1000);
        settleHome = settle;
        home.style.visibility = 'hidden';
        for (const event of settleEvents) {
          window.addEventListener(event, settle, { capture: true, passive: true });
        }
        motion.addEventListener('change', settle);
        arrival.play();
      }

      window.addEventListener('keydown', skip, true);
      motion.addEventListener('change', reduce);
      layer.addEventListener('click', skip);
      skipButton?.focus({ preventScroll: true });
      player.play();
      timer = window.setTimeout(() => {
        player.setScene('leave');
        player.play();
        fade = window.setTimeout(() => {
          layer.classList.add('is-leaving');
          arrive();
        }, 1450);
        finishFade = window.setTimeout(finish, 2000);
      }, player.duration * 1000);
    });
  }

  window.ArcaArkSplash = { run };
})();
