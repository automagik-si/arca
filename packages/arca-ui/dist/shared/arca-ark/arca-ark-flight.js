/* arca-ark-flight.js: the ark as a ship. One engine for three pieces: splash, loading loop, video intro.
   Nothing here is a hand-set curve. Each piece is the ship's equations of motion, integrated step by step (Runge-Kutta 4, 1920 steps a
   second) once, when the piece is first shown; a frame is then one row of that record, so any instant can be drawn exactly and replayed.

   ArcaArkFlight.mount(canvas, { scene, comp, auto, onFrame }) -> { play, stop, seek, setScene, setComp, setRate, redraw, at, scene, duration, loop, rec }
   scene: 'splash' | 'loop' | 'intro'.   comp: 'ark' (the ark alone) | 'beside' (the horizontal logo) | 'stacked'.
   The colour is the canvas's own CSS colour; the ground is whatever is behind the canvas.   Global: ArcaArkFlight. */
(function(root){
'use strict';
var COMPS = {"ark": {"w": 710.4, "h": 488.4, "arkH0": 488.4, "fit": 160, "fitBy": "w", "paths": ["M139.86 0H579.42L528.36 133.2H88.8Z", "M0 177.6H710.4A358.35 358.35 0 0 1 664.62 310.8H45.78A358.35 358.35 0 0 1 0 177.6Z", "M76.41 355.2H633.99A358.35 358.35 0 0 1 355.2 488.4A358.35 358.35 0 0 1 76.41 355.2Z"]}, "beside": {"w": 2041.97, "h": 488.4, "arkH0": 488.4, "fit": 400, "fitBy": "w", "paths": ["M139.86 0H579.42L528.36 133.2H88.8Z", "M0 177.6H710.4A358.35 358.35 0 0 1 664.62 310.8H45.78A358.35 358.35 0 0 1 0 177.6Z", "M76.41 355.2H633.99A358.35 358.35 0 0 1 355.2 488.4A358.35 358.35 0 0 1 76.41 355.2Z", "M981.46 399.99Q940.58 399.99 907.74 379.55Q874.91 359.11 856.33 323.8Q837.74 288.49 837.74 244.51Q837.74 199.91 856.33 164.6Q874.91 129.29 907.74 108.85Q940.58 88.41 981.46 88.41Q1013.67 88.41 1039.07 101.41Q1064.47 114.42 1079.64 137.65Q1094.82 160.88 1096.06 190V297.78Q1094.82 327.52 1079.64 350.44Q1064.47 373.36 1039.07 386.68Q1013.67 399.99 981.46 399.99ZM996.33 325.04Q1030.4 325.04 1051.46 302.43Q1072.52 279.82 1072.52 243.89Q1072.52 220.35 1062.92 202.08Q1053.32 183.8 1036.28 173.58Q1019.25 163.36 996.33 163.36Q974.03 163.36 956.99 173.58Q939.96 183.8 930.35 202.08Q920.75 220.35 920.75 243.89Q920.75 268.05 930.35 286.32Q939.96 304.6 956.99 314.82Q974.03 325.04 996.33 325.04ZM1068.18 393.8V313.27L1081.19 240.17L1068.18 168.32V94.6H1148.71V393.8Z", "M1214.37 393.8V94.6H1295.51V393.8ZM1295.51 228.4 1263.92 207.34Q1269.5 152.21 1296.13 120.31Q1322.77 88.41 1372.95 88.41Q1394.63 88.41 1411.97 95.53Q1429.32 102.65 1443.57 118.76L1392.77 176.99Q1385.96 169.55 1376.35 165.84Q1366.75 162.12 1354.36 162.12Q1328.35 162.12 1311.93 178.54Q1295.51 194.95 1295.51 228.4Z", "M1599.05 399.99Q1553.21 399.99 1516.66 379.55Q1480.11 359.11 1459.05 323.8Q1437.99 288.49 1437.99 244.51Q1437.99 199.91 1459.05 164.6Q1480.11 129.29 1516.97 108.54Q1553.83 87.79 1599.05 87.79Q1634.36 87.79 1664.09 100.79Q1693.83 113.8 1715.51 137.96L1663.47 190.62Q1651.71 177.61 1635.29 170.79Q1618.87 163.98 1599.05 163.98Q1576.75 163.98 1559.1 174.2Q1541.44 184.42 1531.22 202.08Q1521 219.73 1521 243.89Q1521 267.43 1531.22 285.7Q1541.44 303.98 1559.1 314.2Q1576.75 324.42 1599.05 324.42Q1619.49 324.42 1635.91 317.3Q1652.32 310.17 1664.09 296.54L1716.75 349.2Q1693.83 373.98 1664.09 386.99Q1634.36 399.99 1599.05 399.99Z", "M1874.71 399.99Q1833.83 399.99 1801 379.55Q1768.16 359.11 1749.58 323.8Q1731 288.49 1731 244.51Q1731 199.91 1749.58 164.6Q1768.16 129.29 1801 108.85Q1833.83 88.41 1874.71 88.41Q1906.92 88.41 1932.32 101.41Q1957.72 114.42 1972.9 137.65Q1988.07 160.88 1989.31 190V297.78Q1988.07 327.52 1972.9 350.44Q1957.72 373.36 1932.32 386.68Q1906.92 399.99 1874.71 399.99ZM1889.58 325.04Q1923.65 325.04 1944.71 302.43Q1965.77 279.82 1965.77 243.89Q1965.77 220.35 1956.17 202.08Q1946.57 183.8 1929.53 173.58Q1912.5 163.36 1889.58 163.36Q1867.28 163.36 1850.24 173.58Q1833.21 183.8 1823.61 202.08Q1814 220.35 1814 243.89Q1814 268.05 1823.61 286.32Q1833.21 304.6 1850.24 314.82Q1867.28 325.04 1889.58 325.04ZM1961.44 393.8V313.27L1974.44 240.17L1961.44 168.32V94.6H2041.97V393.8Z"]}, "stacked": {"w": 1204.22, "h": 1318.1, "arkH0": 827.9, "fit": 200, "fitBy": "h", "paths": ["M237.08 0H982.19L895.64 225.79H150.53Z", "M0 301.06H1204.22A607.45 607.45 0 0 1 1126.62 526.85H77.6A607.45 607.45 0 0 1 0 301.06Z", "M129.53 602.11H1074.69A607.45 607.45 0 0 1 602.11 827.9A607.45 607.45 0 0 1 129.53 602.11Z", "M143.72 1318.1Q102.83 1318.1 70 1297.65Q37.17 1277.21 18.58 1241.9Q0 1206.59 0 1162.61Q0 1118.01 18.58 1082.7Q37.17 1047.39 70 1026.95Q102.83 1006.51 143.72 1006.51Q175.93 1006.51 201.33 1019.52Q226.72 1032.52 241.9 1055.75Q257.08 1078.98 258.32 1108.1V1215.89Q257.08 1245.62 241.9 1268.54Q226.72 1291.46 201.33 1304.78Q175.93 1318.1 143.72 1318.1ZM158.58 1243.14Q192.65 1243.14 213.71 1220.53Q234.78 1197.92 234.78 1161.99Q234.78 1138.45 225.17 1120.18Q215.57 1101.9 198.54 1091.68Q181.5 1081.46 158.58 1081.46Q136.28 1081.46 119.25 1091.68Q102.21 1101.9 92.61 1120.18Q83.01 1138.45 83.01 1161.99Q83.01 1186.15 92.61 1204.43Q102.21 1222.7 119.25 1232.92Q136.28 1243.14 158.58 1243.14ZM230.44 1311.9V1231.37L243.45 1158.28L230.44 1086.42V1012.7H310.97V1311.9Z", "M376.62 1311.9V1012.7H457.77V1311.9ZM457.77 1146.51 426.18 1125.44Q431.75 1070.31 458.39 1038.41Q485.03 1006.51 535.2 1006.51Q556.88 1006.51 574.23 1013.63Q591.57 1020.76 605.82 1036.86L555.03 1095.09Q548.21 1087.66 538.61 1083.94Q529.01 1080.22 516.62 1080.22Q490.6 1080.22 474.19 1096.64Q457.77 1113.05 457.77 1146.51Z", "M761.31 1318.1Q715.47 1318.1 678.92 1297.65Q642.37 1277.21 621.31 1241.9Q600.25 1206.59 600.25 1162.61Q600.25 1118.01 621.31 1082.7Q642.37 1047.39 679.23 1026.64Q716.09 1005.89 761.31 1005.89Q796.62 1005.89 826.35 1018.9Q856.08 1031.91 877.76 1056.06L825.73 1108.72Q813.96 1095.71 797.54 1088.9Q781.13 1082.08 761.31 1082.08Q739.01 1082.08 721.35 1092.3Q703.7 1102.52 693.47 1120.18Q683.25 1137.83 683.25 1161.99Q683.25 1185.53 693.47 1203.81Q703.7 1222.08 721.35 1232.3Q739.01 1242.52 761.31 1242.52Q781.75 1242.52 798.16 1235.4Q814.58 1228.27 826.35 1214.65L879 1267.3Q856.08 1292.08 826.35 1305.09Q796.62 1318.1 761.31 1318.1Z", "M1036.97 1318.1Q996.08 1318.1 963.25 1297.65Q930.42 1277.21 911.84 1241.9Q893.25 1206.59 893.25 1162.61Q893.25 1118.01 911.84 1082.7Q930.42 1047.39 963.25 1026.95Q996.08 1006.51 1036.97 1006.51Q1069.18 1006.51 1094.58 1019.52Q1119.97 1032.52 1135.15 1055.75Q1150.33 1078.98 1151.57 1108.1V1215.89Q1150.33 1245.62 1135.15 1268.54Q1119.97 1291.46 1094.58 1304.78Q1069.18 1318.1 1036.97 1318.1ZM1051.83 1243.14Q1085.9 1243.14 1106.97 1220.53Q1128.03 1197.92 1128.03 1161.99Q1128.03 1138.45 1118.43 1120.18Q1108.82 1101.9 1091.79 1091.68Q1074.75 1081.46 1051.83 1081.46Q1029.53 1081.46 1012.5 1091.68Q995.46 1101.9 985.86 1120.18Q976.26 1138.45 976.26 1161.99Q976.26 1186.15 985.86 1204.43Q995.46 1222.7 1012.5 1232.92Q1029.53 1243.14 1051.83 1243.14ZM1123.69 1311.9V1231.37L1136.7 1158.28L1123.69 1086.42V1012.7H1204.22V1311.9Z"]}};

/* ---------- the ship, in real units ----------
   The frame is the old flying loop's: 610 by 377 frame units (fu). The ark is 160 fu long there; here that is 24 m, so 1 fu = 0.15 m. */
var FU = 0.15, G = 9.81;
var MASS = 20000;                    // kg
var VC = 107.7 * FU;                 // cruise, m/s: the speed the nearest cloud lines pass at in the old loop (1400 fu in 13 s)
var WARP = 60 * VC;                  // the speed it comes in at: 60 times cruise
var L_MAX = 2.2, L_MIN = 0.2;        // the lifters give between 0.2 and 2.2 times the ship's weight
var KEEL = [1.2, 0.25];              // the keel hangs on its own springs: [Hz, damping ratio]
var P = 6.8;                         // s: the air's slow rise and fall repeats in this time (the old loop's 3.4 s up, 3.4 s down)
var SWELL = [[1, 0.43, 0.0], [2, 0.10, 1.3], [3, 0.06, 2.9]];        // the air's swell: [harmonic of P, m/s2, phase]
/* The word rides ahead of the ship on a push bar with a little give: a
   spring and a damper, along the path and up and down. In the loop the headwind comes in gusts: a gust presses the word back against the
   bar and the ship pushes it forward again. Coming in at warp, the drive's field grips the word a touch harder than the ship, so the word
   sheds its speed a little sooner and the ship arrives pressing it ahead. */
var BAR = [0.8, 0.6];                // the push bar: [Hz, damping ratio]
var GRIP = 0.97;                     // the word sheds its extra speed in 0.97 of the ship's time
var HEAD = [[3, 10, 0.6], [7, 6, 2.1]];       // the headwind's gusts on the word: [harmonic of P, m/s2, phase]
var SUB = 8, DT = 1 / 240;           // a row is kept every 1/240 s; each is 8 steps of 1/1920 s

/* the three pieces. Each is a flight plan: where the ship starts and what holds it. The motion is what the equations then give.
   tauS, tauC: how fast the ship and the camera each shed their extra speed (s). The camera sheds it sooner, so the ship gains on it,
   comes into the frame, and stops gaining exactly when both are down to cruise. hold: the height hold [Hz, damping ratio]. */
var PLANS = {
  /* the splash: the ship gains on the camera and comes into the frame from behind. w: the warp it comes in at, as a multiple of cruise;
     130 keeps its start outside even a very wide window. The page's splash shows this scene MIRRORED (its canvas is flipped), so there the
     ark faces left, comes in from the right and leaves on the left. */
  splash: { name: 'Splash screen', end: 3.2, warp: true, w: 130, tauS: 0.30, tauC: 0.20, hold: [0.9, 1.0], y0: 1.5, swell: 0 },
  /* the logo coming home into a page's header, from the left: the ship gains on the camera, pressing the word ahead of it */
  home: { name: 'Into the header', end: 3.2, warp: true, tauS: 0.30, tauC: 0.20, hold: [0.9, 1.0], y0: 1.5, swell: 0 },
  loop: { name: 'Loading loop', loop: true, period: P, hold: [0.16, 0.38], y0: 0, swell: 1 },
  /* the ship LEAVES: the arrival's law run the other way. The drive takes hold in proportion to the speed already gained, so the ship
     eases off its place and is gone at warp. */
  leave: { name: 'Leaving', end: 2.0, warp: true, leave: true, w: 130, tauS: 0.30, tauC: 0.20, hold: [0.9, 1.0], y0: 0, swell: 0 },
  intro: { name: 'Video intro', end: 6.4, warp: true, tauS: 0.545, tauC: 0.45, hold: [0.5, 1.0], y0: 2.5, swell: 0 }
};

/* ---------- the equations of motion ----------
   state q = [c camera's distance, vc camera's speed, x ship's place ahead of its rest place in the frame, vs ship's speed,
              y height above the hold line, w climb rate, z keel's sag against the hull, u its rate,
              xw the word's place ahead of its rest place, vw its speed, yw its height, ww its climb rate]
   along the path (the drive's field gives way in proportion to the speed still to lose: one law from warp to cruise, no hand-over):
       vs' = -(vs - VC) / tauS        vc' = -(vc - VC) / tauC        x' = vs - vc        c' = vc
   up and down:   m w' = L - m g + m swell,   L = m g + m (-om^2 y - 2 ze om w), kept within L_MIN m g .. L_MAX m g
   the keel:      u' = -ok^2 z - 2 zk ok u - w'      (a weight on a spring, shaken by the hull's own acceleration)
   the word:      vw' = -(vw - VC) / (GRIP tauS) - ob^2 (xw - x) - 2 zb ob (vw - vs) - headwind(t)        xw' = vw - vc
                  ww' = -ob^2 (yw - y) - 2 zb ob (ww - w)                                                  yw' = ww */
function swell(t){ var a = 0; for (var i = 0; i < SWELL.length; i++) a += SWELL[i][1] * Math.sin(2 * Math.PI * SWELL[i][0] * t / P + SWELL[i][2]); return a; }
function headwind(t){ var a = 0; for (var i = 0; i < HEAD.length; i++) a += HEAD[i][1] * Math.sin(2 * Math.PI * HEAD[i][0] * t / P + HEAD[i][2]); return a; }
function deriv(pl, t, q, o){
  var om = 2 * Math.PI * pl.hold[0], ze = pl.hold[1], ok = 2 * Math.PI * KEEL[0], zk = KEEL[1];
  var L = MASS * G + MASS * (-om * om * q[4] - 2 * ze * om * q[5]); if (L > L_MAX * MASS * G) L = L_MAX * MASS * G; if (L < L_MIN * MASS * G) L = L_MIN * MASS * G;
  var ay = L / MASS - G + pl.swell * swell(t);
  var sg = pl.leave ? 1 : -1;      // arriving sheds speed; leaving gains it by the same law
  o[0] = q[1]; o[1] = pl.warp ? sg * (q[1] - VC) / pl.tauC : 0; o[2] = q[3] - q[1]; o[3] = pl.warp ? sg * (q[3] - VC) / pl.tauS : 0;
  o[4] = q[5]; o[5] = ay; o[6] = q[7]; o[7] = -ok * ok * q[6] - 2 * zk * ok * q[7] - ay; o.L = L;
  var ob = 2 * Math.PI * BAR[0], zb = BAR[1];
  o[8] = q[9] - q[1]; o[9] = (pl.warp ? sg * (q[9] - VC) / (GRIP * pl.tauS) : 0) - ob * ob * (q[8] - q[2]) - 2 * zb * ob * (q[9] - q[3]) - (pl.swell ? headwind(t) : 0);
  o[10] = q[11]; o[11] = -ob * ob * (q[10] - q[4]) - 2 * zb * ob * (q[11] - q[5]); return o;
}
function step(pl, t, q, h){
  var k1 = deriv(pl, t, q, []), a = [], b = [], c = [], n = [], i;
  for (i = 0; i < 12; i++) a[i] = q[i] + 0.5 * h * k1[i]; var k2 = deriv(pl, t + 0.5 * h, a, []);
  for (i = 0; i < 12; i++) b[i] = q[i] + 0.5 * h * k2[i]; var k3 = deriv(pl, t + 0.5 * h, b, []);
  for (i = 0; i < 12; i++) c[i] = q[i] + h * k3[i]; var k4 = deriv(pl, t + h, c, []);
  for (i = 0; i < 12; i++) n[i] = q[i] + h * (k1[i] + 2 * k2[i] + 2 * k3[i] + k4[i]) / 6; return n;
}
/* fly the plan once and keep the record. A loop is flown for six periods first, so what is kept is the steady ride and it closes on itself. */
var RECS = {};
function fly(name){
  if (RECS[name]) return RECS[name];
  var pl = PLANS[name], WP = (pl.w || 60) * VC, W = pl.warp ? WP : VC, h = DT / SUB, t = 0, i, k, d;
  var x0 = pl.warp ? -(WP - VC) * (pl.tauS - pl.tauC) : 0, q = [0, W, x0, W, pl.y0, 0, 0, 0, x0, W, pl.y0, 0];
  if (pl.leave){ var es0 = VC + (WP - VC) * Math.exp(-pl.end / pl.tauS), ec0 = VC + (WP - VC) * Math.exp(-pl.end / pl.tauC);      // it starts at rest in its place, with the little speed the law needs to take hold
    q = [0, ec0, 0, es0, 0, 0, 0, 0, 0, es0, 0, 0]; }      // the start place is the one from which the ship ends exactly at rest in its place
  if (pl.loop) for (i = 0; i < Math.round(6 * pl.period / h); i++){ q = step(pl, t, q, h); t += h; }
  var n = Math.round((pl.loop ? pl.period : pl.end) / DT), r = { name: name, plan: pl, n: n, dt: DT, t0: t, c: [], vc: [], x: [], vs: [], y: [], w: [], z: [], ax: [], ay: [], L: [], xw: [], vw: [], yw: [] };
  for (i = 0; i <= n; i++){ d = deriv(pl, t, q, []);
    r.c.push(q[0]); r.vc.push(q[1]); r.x.push(q[2]); r.vs.push(q[3]); r.y.push(q[4]); r.w.push(q[5]); r.z.push(q[6]); r.ax.push(d[3]); r.ay.push(d[5]); r.L.push(d.L); r.xw.push(q[8]); r.vw.push(q[9]); r.yw.push(q[10]);
    for (k = 0; k < SUB; k++){ q = step(pl, t, q, h); t += h; } }
  if (pl.loop) r.closes = Math.max(Math.abs(r.y[n] - r.y[0]), Math.abs(r.xw[n] - r.xw[0]), Math.abs(r.yw[n] - r.yw[0]));
  r.give = 0; for (i = 0; i <= n; i++) r.give = Math.max(r.give, Math.abs(r.xw[i] - r.x[i]));      // the most the bar gives, m
  if (pl.warp && !pl.leave){      // the same motion from the exact formulas, to check the steps against: v = VC + (WARP - VC) e^(-t/tau)
    var ev = 0, ex = 0; for (i = 0; i <= n; i++){ var tt = i * DT, es = Math.exp(-tt / pl.tauS), ec = Math.exp(-tt / pl.tauC);
      ev = Math.max(ev, Math.abs(r.vs[i] - (VC + (WP - VC) * es))); ex = Math.max(ex, Math.abs(r.x[i] + (WP - VC) * (pl.tauS * es - pl.tauC * ec))); }
    r.errV = ev; r.errX = ex; }
  return (RECS[name] = r);
}
function at(r, t){      // the record at time t, between its rows
  var pl = r.plan, laps = 0; if (pl.loop){ laps = Math.floor(t / pl.period); t -= laps * pl.period; } else if (t > pl.end) t = pl.end; if (t < 0) t = 0;
  var x = t / r.dt, i = Math.min(r.n - 1, Math.floor(x)), f = x - i, g = function(a){ return a[i] + (a[i + 1] - a[i]) * f; };
  return { t: t, c: g(r.c) + laps * (r.c[r.n] - r.c[0]) - r.c[0], vc: g(r.vc), x: g(r.x), vs: g(r.vs), y: g(r.y), w: g(r.w), z: g(r.z), ax: g(r.ax), ay: g(r.ay), L: g(r.L), xw: g(r.xw), vw: g(r.vw), yw: g(r.yw) };
}

/* ---------- the sky ----------
   The old loop's cloud lines, each at its place, in three depths. A line passes at the camera's speed times its depth, and comes round every 1400 fu.
   [x, y, width, height, opacity, depth, where in its round it starts (0 to 1)]. The lines of depth 1 run in the two gaps of the hull. */
var NEAR = 1, MID = 13 / 21, FAR = 13 / 34;
var CLOUDS = [[377, 55, 89, 2, 0.4, FAR, 0.5], [89, 89, 144, 3, 0.45, MID, 0.5], [96, 'g1', 121, 'g', 0.5, NEAR, 0.5], [34, 'g2', 89, 'g', 0.5, NEAR, 4.6 / 13],
  [430, 'g2', 55, 'g', 0.5, NEAR, 8.9 / 13], [420, 271, 144, 3, 0.45, MID, 13 / 21], [144, 305, 233, 2, 0.4, FAR, 21 / 34], [500, 134, 34, 2, 0.4, FAR, 9 / 34],
  [288, 58, 4, 4, 0.5, FAR, 12 / 34], [517.5, 230.5, 5, 5, 0.5, MID, 8 / 21], [68.5, 288.5, 3, 3, 0.5, FAR, 25 / 34], [168.5, 128.5, 3, 3, 0.5, MID, 15 / 21]];

function mount(cv, opt){
  opt = opt || {};
  var ctx = cv.getContext('2d'), bcv = document.createElement('canvas'), bctx = bcv.getContext('2d');
  var vw = 0, vh = 0, dpr = 1, S = 1, ox = 0, oy = 0, fg = '#f3e9dd', rec, comp, c, base = 0, T = 0, rate = 1, playing = false, last = 0, seen = true;
  var frame = 0, observer, intersection;
  var calm = root.matchMedia && root.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var EXPOSURE = 1 / 24, N = 12;      // the shutter stays open a 24th of a second: whatever moves is drawn as long as it travels in that time

  function layout(){      // where the logo sits in the 610 by 377 frame, and where the hull's two gaps are
    c = COMPS[comp]; c.k = c.fit / (c.fitBy === 'h' ? c.h : c.w); c.x = (610 - c.w * c.k) / 2; c.y = (377 - c.h * c.k) / 2;
    c.g = c.arkH0 * c.k / 11; c.g1 = c.y + 3 * c.g; c.g2 = c.y + 7 * c.g;
    if (!c.p2d) c.p2d = c.paths.map(function(d){ return new Path2D(d); });
  }
  function hull(g, st){      // the logo at one instant: the hull at its height, the keel on its springs, the word on its bar. Up on the page is minus.
    for (var i = 0; i < c.p2d.length; i++){ g.save();
      if (i < 3) g.translate(c.x + st.x / FU, c.y - st.y / FU - (i === 2 ? st.z / FU : 0)); else g.translate(c.x + st.xw / FU, c.y - st.yw / FU);
      g.scale(c.k, c.k); g.fill(c.p2d[i]); g.restore(); } }
  function draw(t){
    if (!rec || !vw) return;
    var st = at(rec, t), cf = (base + st.c) / FU, vcf = st.vc / FU, i, b, x, k;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.globalAlpha = 1; ctx.clearRect(0, 0, vw, vh);
    ctx.setTransform(dpr * S, 0, 0, dpr * S, ox * dpr, oy * dpr); ctx.fillStyle = fg;
    ctx.save(); if (opt.sky !== false && !opt.fill){ ctx.beginPath(); ctx.rect(0, 0, 610, 377); ctx.clip(); }      // sky: false draws the logo only, with no cloud lines and no frame
    for (i = 0; opt.sky !== false && i < CLOUDS.length; i++){ b = CLOUDS[i]; var y = b[1] === 'g1' ? c.g1 : b[1] === 'g2' ? c.g2 : b[1], h = b[3] === 'g' ? c.g : b[3], smear = vcf * b[5] * EXPOSURE;
      x = b[0] + 700 - ((cf * b[5] + b[6] * 1400) % 1400 + 1400) % 1400; if (opt.fill){ var half = vw / S / 2 + 60; x = ((x - 305 + half) % (2 * half) + 2 * half) % (2 * half) - half + 305; }      // in a full window a line comes round at the window's own edges
      ctx.globalAlpha = b[4] * 0.6;      // its length is calculated; its strength is kept, so the streaks stay readable at warp
      ctx.fillRect(x, y, b[2] + smear, h); }
    ctx.globalAlpha = 1;
    var speed = Math.max(Math.abs(st.vs - st.vc), Math.abs(st.vw - st.vc)) / FU;      // the fastest of the ship and the word across the frame, fu a second
    if (speed * EXPOSURE * S < 0.6) hull(ctx, st);
    else { bctx.setTransform(1, 0, 0, 1, 0, 0); bctx.globalCompositeOperation = 'source-over'; bctx.clearRect(0, 0, bcv.width, bcv.height);
      bctx.setTransform(dpr * S, 0, 0, dpr * S, ox * dpr, oy * dpr); bctx.globalCompositeOperation = 'lighter'; bctx.fillStyle = '#fff'; bctx.globalAlpha = 1 / N;
      for (k = 0; k < N; k++) hull(bctx, at(rec, Math.max(0, t - EXPOSURE * (k + 0.5) / N)));
      bctx.setTransform(1, 0, 0, 1, 0, 0); bctx.globalCompositeOperation = 'source-in'; bctx.globalAlpha = 1; bctx.fillStyle = fg; bctx.fillRect(0, 0, bcv.width, bcv.height);
      ctx.save(); ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.drawImage(bcv, 0, 0); ctx.restore(); }
    ctx.restore();
    if (opt.onFrame) opt.onFrame(st, api);
  }
  function size(){
    vw = cv.clientWidth; vh = cv.clientHeight; if (!vw || !vh) return;
    dpr = Math.min(2, root.devicePixelRatio || 1); cv.width = bcv.width = Math.round(vw * dpr); cv.height = bcv.height = Math.round(vh * dpr);
    fg = getComputedStyle(cv).color; S = Math.min(vw / 610, vh / 377); ox = (vw - 610 * S) / 2; oy = (vh - 377 * S) / 2;
    if (opt.fill){ S = Math.min(vh / 377, vw / 400); ox = (vw - 610 * S) / 2; oy = (vh - 377 * S) / 2; }      // fill: the whole window is the sky; nothing is cut at the frame's edge
    if (opt.scale){ S = opt.scale; ox = opt.ox || 0; oy = opt.oy || 0; }      // a given scale and place: for the logo arriving in a page's header
    draw(T);
  }
  function stop(){ playing = false; if (frame) cancelAnimationFrame(frame); frame = 0; }
  function tick(now){
    frame = 0;
    if (!playing) return;
    if (seen){ T += Math.min(0.05, (now - last) / 1000) * rate; if (!api.loop && T >= api.duration){ T = api.duration; playing = false; } draw(T); }
    last = now; if (playing) frame = requestAnimationFrame(tick);
  }
  var api = {
    play: function(){ stop(); T = 0; playing = true; last = performance.now(); frame = requestAnimationFrame(tick); },
    stop: stop,
    destroy: function(){ stop(); if (observer) observer.disconnect(); if (intersection) intersection.disconnect(); },
    seek: function(t){ stop(); T = t === 'end' ? (api.loop ? 0 : api.duration) : t; draw(T); },
    setRate: function(r){ rate = r; },
    setComp: function(name){ comp = COMPS[name] ? name : 'ark'; layout(); draw(T); },
    /* when one piece follows another on the same canvas, the sky carries on from where it was: the cloud lines do not jump */
    setScene: function(name){ if (rec) base += at(rec, T).c; rec = fly(name); api.scene = name; api.rec = rec; api.loop = !!rec.plan.loop; api.duration = rec.plan.loop ? rec.plan.period : rec.plan.end; stop(); T = 0; draw(T); },
    redraw: function(){ size(); }, at: function(t){ return at(rec, t); }, playing: function(){ return playing; }, time: function(){ return T; },
    /* where the logo rests on the canvas, in CSS pixels: the whole logo, and its ark */
    box: function(){ return { x: ox + c.x * S, y: oy + c.y * S, w: c.w * c.k * S, h: c.h * c.k * S, arkW: c.arkH0 * 16 / 11 * c.k * S, arkH: c.arkH0 * c.k * S }; }
  };
  comp = COMPS[opt.comp] ? opt.comp : 'ark'; layout(); api.setScene(opt.scene || 'loop'); size();
  if (root.ResizeObserver){ observer = new ResizeObserver(size); observer.observe(cv); }
  if (opt.auto){      // rest on the still logo; play when it comes into view, unless the visitor asked for less motion
    api.seek('end');
    if (!calm && root.IntersectionObserver){ intersection = new IntersectionObserver(function(es){ seen = es[0].isIntersecting;
      if (seen && !playing && (api.loop || !cv._played)){ cv._played = true; api.play(); } }, { threshold: 0.4 }); intersection.observe(cv); }
  }
  return api;
}
/* where a logo rests in the 610 by 377 frame, in frame units */
function rest(name){ var c = COMPS[name], k = c.fit / (c.fitBy === 'h' ? c.h : c.w); return { x: (610 - c.w * k) / 2, y: (377 - c.h * k) / 2, w: c.w * k, h: c.h * k }; }
root.ArcaArkFlight = { mount: mount, fly: fly, plans: PLANS, rest: rest,
  model: { FU: FU, G: G, MASS: MASS, VC: VC, WARP: WARP, L_MAX: L_MAX, L_MIN: L_MIN, KEEL: KEEL, P: P, SWELL: SWELL, BAR: BAR, GRIP: GRIP, HEAD: HEAD, DT: DT, SUB: SUB },
  calm: function(){ return root.matchMedia && root.matchMedia('(prefers-reduced-motion: reduce)').matches; } };
})(window);
