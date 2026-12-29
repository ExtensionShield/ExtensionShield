import type { CSSProperties } from "react";
import s from "./WelcomePicture.module.css";

/**
 * The picture from our extension's welcome screen (packages/extension/src/popup.html):
 * the shield looks after a row of extensions and the unused one leaves. It
 * plays once for about five seconds, then rests on its finished state.
 */
export function WelcomePicture() {
  return (
    <svg className={s.welcome} viewBox="40 32 360 240" width="360" height="240" aria-hidden="true">
      <defs><linearGradient id="welcomeShield" x1="0" y1="0" x2="0" y2="1"><stop stopColor="#38c96c"/><stop offset="1" stopColor="#169447"/></linearGradient></defs>
      <g className={s.lines}>
        <path pathLength={1} d="M220 154V180"/>
        <path className={s.isKept} pathLength={1} style={{ "--from": "path('M220 180Q220 190 210 190H86Q76 190 76 200V214')" } as CSSProperties} d="M220 180Q220 190 210 190H122Q112 190 112 200V214"/>
        <path className={s.isKept} pathLength={1} style={{ "--from": "path('M220 180Q220 190 210 190H158Q148 190 148 200V214')" } as CSSProperties} d="M220 180Q220 190 210 190H194Q184 190 184 200V214"/>
        <path className={s.isKept} pathLength={1} style={{ "--from": "path('M220 180Q220 190 220 190H220Q220 190 220 200V214')" } as CSSProperties} d="M220 180Q220 190 230 190H246Q256 190 256 200V214"/>
        <path className={s.isKept} pathLength={1} style={{ "--from": "path('M220 180Q220 190 230 190H282Q292 190 292 200V214')" } as CSSProperties} d="M220 180Q220 190 230 190H318Q328 190 328 200V214"/>
        <path className={s.isCut} pathLength={1} d="M220 180Q220 190 230 190H354Q364 190 364 200V214"/>
      </g>
      <g className={s.close}><g className={s.ext} style={{ "--i": "0", "--x": "-20px", "--y": "-120px", "--r": "-16deg", "--o": "112px 240px" } as CSSProperties}><g className={s.tile}><rect x="86" y="214" width="52" height="52" rx="14"/><path transform="translate(99 227) scale(1.083)" d="M8 4h6l4 4v12H8zM14 4v4h4M10.5 12.5h5M10.5 16h5"/></g><g transform="translate(134 218)"><g className={`${s.mark} ${s.isOk}`}><circle r="9"/><path d="M-3.2.2-1 2.5 3.3-2.2"/></g></g></g></g>
      <g className={s.close}><g className={s.ext} style={{ "--i": "1", "--x": "-70px", "--y": "-60px", "--r": "12deg", "--o": "184px 240px" } as CSSProperties}><g className={s.tile}><rect x="158" y="214" width="52" height="52" rx="14"/><path transform="translate(171 227) scale(1.083)" d="M4 8.5h11V19H4zM8.5 8.5V5H20v10.5h-5"/></g><g transform="translate(206 218)"><g className={`${s.mark} ${s.isOk}`}><circle r="9"/><path d="M-3.2.2-1 2.5 3.3-2.2"/></g></g></g></g>
      <g className={s.close}><g className={s.ext} style={{ "--i": "2", "--x": "-150px", "--y": "-150px", "--r": "-10deg", "--o": "256px 240px" } as CSSProperties}><g className={s.tile}><rect x="230" y="214" width="52" height="52" rx="14"/><path transform="translate(243 227) scale(1.083)" d="M4 5v7l8 8 7-7-8-8zM8.200 9.200v.01"/></g><g transform="translate(278 218)"><g className={`${s.mark} ${s.isLook}`}><circle r="9"/><path d="M0-3.3V.6M0 3.1v.1"/></g></g></g></g>
      <g className={s.close}><g className={s.ext} style={{ "--i": "3", "--x": "80px", "--y": "-90px", "--r": "14deg", "--o": "328px 240px" } as CSSProperties}><g className={`${s.tile} ${s.isDim}`}><rect x="302" y="214" width="52" height="52" rx="14"/><path transform="translate(315 227) scale(1.083)" d="M12 7c-2-1.6-4.6-2-8-2v13c3.400 0 6 .4 8 2 2-1.600 4.600-2 8-2V5c-3.400 0-6 .4-8 2zm0 0v13"/></g><g transform="translate(349 217)"><g className={`${s.mark} ${s.isOff}`}><rect x="-13" y="-8" width="26" height="16" rx="8"/><circle cx="-5" r="5"/></g></g></g></g>
      <g className={`${s.ext} ${s.isGone}`} style={{ "--i": "4", "--x": "20px", "--y": "-160px", "--r": "-14deg", "--o": "364px 240px" } as CSSProperties}><g className={s.tile}><rect x="338" y="214" width="52" height="52" rx="14"/><path transform="translate(351 227) scale(1.083)" d="M4 8h4l1.5-2.5h5L16 8h4v11H4zM12 16.2a3 3 0 1 0 0-6 3 3 0 0 0 0 6"/></g></g>
      <g transform="translate(142.67 24.53) scale(1.5467)"><g className={s.shield}><path fill="url(#welcomeShield)" d="M50 10 L75 20 L75 45 Q75 65 50 85 Q25 65 25 45 L25 20 Z"/><path className={s.tick} pathLength={1} d="M39.5 46 47 53.5 61 38.5"/></g></g>
    </svg>
  );
}
