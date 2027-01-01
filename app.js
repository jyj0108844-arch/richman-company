/* ==========================================================================
 *  리치맨 컴퍼니 (RICHMAN COMPANY) · 10F 사옥 보드 — app.js
 *  - 의존성 없는 바닐라 JS. config.js(window.RC_CONFIG)로 잠금·Firebase 설정.
 *  - Firebase 가 없으면 localStorage 로만 저장되는 '로컬 프로토타입 모드'.
 *  - 민감정보(계좌·주민번호·카드·토큰·실제 비밀번호)는 이 파일에 없습니다.
 * ========================================================================== */
(function () {
  'use strict';

  /* ───────────────────────── 0. 설정 · 유틸 ───────────────────────── */
  const CFG = Object.assign({
    siteName: '리치맨 컴퍼니',
    siteSub: 'RICHMAN COMPANY',
    version: '0.1.0-prototype',
    passwordHash: '',
    demoPassword: '',
    firebase: null,
    dbRoot: 'richman_company_v1',
    deployed: false
  }, window.RC_CONFIG || {});

  const LSK = {
    state: 'richman_company_board_v1',
    theme: 'rc_theme',
    author: 'rc_author',
    unlocked: 'rc_unlocked_session',
    qc: 'rc_qc_v1',
    chatAuthor: 'rc_chat_author'
  };

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const pad2 = (n) => String(n).padStart(2, '0');
  const isoDate = (d) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  const genId = (p) => p + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  const DOW_KO = ['일', '월', '화', '수', '목', '금', '토'];
  /* 한국어 조사 '로/으로' 자동 선택 — 받침이 없거나 ㄹ 받침이면 '로', 그 밖의 받침이면 '으로' */
  const roJosa = (word) => {
    const s = String(word == null ? '' : word).trim();
    const c = s.charCodeAt(s.length - 1);
    if (!(c >= 0xAC00 && c <= 0xD7A3)) return '로';
    const jong = (c - 0xAC00) % 28;
    return (jong !== 0 && jong !== 8) ? '으로' : '로';
  };

  function fmtTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d)) return '';
    const now = new Date();
    const hm = pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    if (isoDate(d) === isoDate(now)) return '오늘 ' + hm;
    const y = new Date(now); y.setDate(now.getDate() - 1);
    if (isoDate(d) === isoDate(y)) return '어제 ' + hm;
    return pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + hm;
  }

  function logoSvg(id) {
    return `<svg class="brand-mark" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="리치맨 컴퍼니 로고">
      <defs><linearGradient id="lg_${id}" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#f8e0a0"/><stop offset="1" stop-color="#c08e26"/>
      </linearGradient></defs>
      <rect x="2" y="2" width="60" height="60" rx="17" fill="url(#lg_${id})"/>
      <rect x="19" y="12" width="26" height="40" rx="3" fill="#141b2c"/>
      <path d="M19 17.7h26M19 23.4h26M19 29.1h26M19 34.8h26M19 40.5h26M19 46.2h26" stroke="#f4d586" stroke-width="1.8"/>
      <circle cx="24" cy="15.2" r="1.15" fill="#f4d586"/><circle cx="29" cy="15.2" r="1.15" fill="#f4d586"/><circle cx="34" cy="15.2" r="1.15" fill="#f4d586"/>
    </svg>`;
  }

  /* SHA-256 (UTF-8 문자열 → 64자리 hex). 비밀번호 해시 비교 전용. */
  function sha256(str) {
    const ascii = unescape(encodeURIComponent(str));
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    const maxWord = Math.pow(2, 32);
    let result = '';
    const words = [];
    const bitLen = ascii.length * 8;
    const H = sha256._h || (sha256._h = []);
    const K = sha256._k || (sha256._k = []);
    let primeCounter = K.length;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        H[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
        K[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    let s = ascii + '\x80';
    while (s.length % 64 - 56) s += '\x00';
    for (let i = 0; i < s.length; i++) {
      const j = s.charCodeAt(i);
      if (j >> 8) return '';
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (bitLen / maxWord) | 0;
    words[words.length] = bitLen;
    let hash = H.slice(0, 8);
    for (let j = 0; j < words.length;) {
      const w = words.slice(j, j += 16);
      const oldHash = hash.slice();
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = hash[0], e = hash[4];
        const t1 = (hash[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & hash[5]) ^ ((~e) & hash[6])) + K[i] +
          (w[i] = i < 16 ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10)) | 0) | 0)) | 0;
        const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]))) | 0;
        hash = [(t1 + t2) | 0].concat(hash);
        hash[4] = (hash[4] + t1) | 0;
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j >= 0; j--) {
        const b = (hash[i] >> (j * 8)) & 255;
        result += (b < 16 ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  function copyText(text, okMsg) {
    const done = () => toast(okMsg || '복사됐어요');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else fallbackCopy(text, done);
  }
  function fallbackCopy(text, cb) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    if (cb) cb();
  }
  let toastTimer = null;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg; t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 1900);
  }

  /* ───────────────────────── 1. 데이터 ───────────────────────── */
  const CHANNELS = [
    { id: 'all', name: '전사 공통', short: '전사', handle: '', floor: '10F', accent: '#c9a23a', url: '', team: '전 채널 공통 원칙 · 하드 스톱 · 키워드 자동화', focus: '6개 채널 공통 지침과 대표님 확인 항목', cadence: '매일 09:30 키워드 자동화', status: '운영 중', ai: ['김비서'] },
    { id: 'gatigaja', name: '같이가자 여행', short: '같이가자', handle: '@gatigajatravel', floor: '5F', accent: '#3d9be9', url: 'https://www.youtube.com/@gatigajatravel',
      team: '팀5_같이가자_여행 v5 · 6역할 + 독립 QA(G-1~G-5)', focus: 'SEASON 0 입문 4종 · 오사카 2호 3부작 · Blender 3D 지도 · AI 재현 이미지 원칙',
      cadence: '주 2~3회 롱폼(15~20분) + 쇼츠 · 3부작은 하루씩 공개', status: '정비 완료 · Phase 1 진행', ai: ['김실장', '꼼꼼이(Muse)', '데스크탑 Aside · Blender 5.3.1'] },
    { id: 'pokemon', name: '리치맨 포켓몬', short: '포켓몬', handle: '@richmanpokemon', floor: '4F', accent: '#f0bc30', url: 'https://www.youtube.com/@richmanpokemon',
      team: '김실장 4개 팀 + 매일 09:30 전략기획팀 + 롱폼 전담팀 + 홍보팀', focus: '데일리 뉴스 · 쇼츠 · 롱폼(20곡×20카드) · 신태경 이사님 사전 컨펌',
      cadence: '월·목 17:10 롱폼·데일리 뉴스 · 쇼츠 매일 09:00 · 20:00', status: '운영 중 · 이사님 컨펌 대기', ai: ['김실장', '데스크탑 Aside', '김비서(업로드·고정 댓글)'] },
    { id: 'collectors', name: '리치맨 컬렉터스', short: '컬렉터스', handle: '@richmancollectors', floor: '3F', accent: '#9b7df7', url: 'https://www.youtube.com/@richmancollectors',
      team: '기획 · 글로벌 경매/진품 검증 · 스토리 · 패키징 · 마케팅/홍보 · 독립 QA', focus: '세계의 진품 컬렉션 · 경매 낙찰가 · 진품 검증 · 스토리',
      cadence: '수·토 19:00 본편 · 21:00 쇼츠 (큰 이슈 때 유연 추가)', status: '운영 중', ai: ['김실장', '김비서', '꼼꼼이(Muse)'] },
    { id: 'runningpop', name: 'RUNNING POP | 러닝팝', short: '러닝팝', handle: '@rp42195', floor: '2F', accent: '#f07a3f', url: 'https://www.youtube.com/@rp42195',
      team: '6개 본부: 기획 · 전국대회/뉴스/MOVE+ · 신상제휴 · 비주얼/음원 · 마케팅/홍보(쇼츠 전담 구성팀) · 독립 QA',
      focus: '매거진 ISSUE(20곡) · RUN NEWS · MOVE+ · 쇼츠 전담 구성팀 · 포인터 5종 세트',
      cadence: '매주 화 17:00 매거진 ISSUE (주 1회 고정 · 월 마감·검수) · 쇼츠 상시 순환', status: '운영 중 · ISSUE 18 본제작 v3', ai: ['노트북 Aside', '김실장', '김비서'] },
    { id: 'dawn', name: '새벽 레코드 | 감성 락발라드 · R&B', short: '새벽 레코드', handle: '@새벽레코드04', floor: '1F', accent: '#e06a9b', url: 'https://www.youtube.com/@새벽레코드04',
      team: '작사분석팀 승계 + A&R · MV · 유통/음저협 · 마케팅/홍보 · 독립 QA', focus: '소등연기 · 서한 · 신곡 작사분석팀 · MV(꼼꼼이) · KGMUSIC 유통',
      cadence: '신곡·MV 발매 일정에 맞춰 공개 · 쇼츠 홍보 병행', status: '운영 중 · 신곡 MV 승인 대기', ai: ['꼼꼼이(Muse) MV', '김비서', '작사분석팀'] },
    { id: 'aibrief', name: '오늘의 AI 브리핑', short: 'AI 브리핑', handle: '@aibrieftodaykr', floor: '1F', accent: '#35bfae', url: 'https://www.youtube.com/@aibrieftodaykr',
      team: '편성 · AI 취재/팩트체크 · 쉬운 해설 · 패키징 · 마케팅/홍보 · 독립 QA', focus: '매일 아침 AI 뉴스 · 쉽게 풀어쓰기 · 팩트체크 · 출처',
      cadence: '평일 매일 08:00 본편 · 쇼츠 12:10', status: '운영 중', ai: ['김실장', '김비서', 'Claude · ChatGPT(취재 보조)'] },
    { id: 'history', name: '역사영화관', short: '역사영화관', handle: '(개설 전 · 핸들 미확인)', floor: '7F', accent: '#c9924a', url: '', planned: true,
      team: '전용 6파트: ① 고증·선행자료수집(하드 블록) ② 단편영화 스토리·대본 ③ 3D 지도·타임랩스(Natural Earth + Blender 3D) ④ Muse 비주얼 파트(멀티소스 이미지) ⑤ 핵심 요약·SEO 이중그물 ⑥ 편집·사운드·자막(KO/EN/JA)',
      focus: '「역사영화관」 — “시험 볼 때 장면이 그대로 떠오르는 단편영화형 교과 역사” · 슬로건 “교과서 역사가 단편영화로 흐른다” · 제목 딱지 금지 / 재생목록·설명란 하단 교과 태그',
      cadence: '준비중 — 편성 미확정 (제안: 본편 주 1회 + 53초 지도 타임랩스 쇼츠 주 2회)', status: '정식 편입 · 준비중 (채널 개설 전 · 핸들 가용성 미확인)', ai: ['김실장', '김비서', '꼼꼼이(Muse) 비주얼', 'ChatGPT · Claude', '데스크탑 Aside · Blender 3D'] },
    { id: 'videolab', name: 'VIDEO LAB — 뮤직비디오 · 영상 전담팀', short: 'VIDEO LAB', handle: '(영상 전담팀 · 신설)', floor: '9F', accent: '#d15fd6', url: '', planned: true,
      team: '① 연출·스토리보드/시네마토그래피 ② AI 영상·이미지·VFX 워크플로우 ③ 편집·리듬/BPM 컷·색보정·모션타이포 ④ 스마트폰 6인치·특집편 기준선 QC 연계',
      focus: 'MV · 쇼츠 · 릴스 · 롱폼의 연출·편집·촬영·조명·색보정·모션그래픽·AI 영상 툴 스킬을 매일 분석·비축하고 제작을 총기획',
      cadence: '매일 스킬 분석·비축 — 곡·기획이 들어오면 MV·영상 제작 총기획', status: '신설 · 2027-01-01 (9F 전용 영상 층)', ai: ['김비서', '김실장', '노트북 Aside · yungpop', '꼼꼼이(Muse)', 'Claude · ChatGPT'] },
    { id: 'yungpopmusic', name: 'YUNGPOP MUSIC 레이블', short: 'YUNGPOP MUSIC', handle: '(음반 레이블 · 신설)', floor: '8F', accent: '#1ec8b6', url: '', planned: true,
      team: '작사가 분석팀(LYRIC LAB) · 작곡가·프로듀서 분석팀(SOUND LAB) · Suno 전담 분석·연구팀(SUNO LAB) · 전문 마스터링·사운드 엔지니어링팀(MASTERING LAB) · 일일 곡·가사 R&D 아카이브(저장고)',
      focus: '국내·해외 히트 작사가·작곡가 문법 분석 · AI 티 제거 · 6개 장르별 독립 작사·사운드 스킬 · 가사→Suno Style Prompt 변환 · Suno 메타태그·기능·오류 처방 · 플랫폼 라우드니스·AI 클린업·최종 마스터 · 좋은 가사·곡 매일 저장',
      cadence: '매일 스킬 분석 + 좋은 가사·곡 시안 아카이브 저장 (버전 관리)', status: '신설 · 2027-01-01 (8F 전용 레이블 층)', ai: ['김비서', '김실장', '노트북 Aside', '데스크탑 Aside', 'Claude · ChatGPT'] },
    { id: 'cancer', name: '암 리포트 매거진 (가칭)', short: '암 리포트', handle: '(개설 전)', floor: 'NEW', accent: '#3fb0a3', url: '', planned: true,
      team: '총괄 편집장·기획팀 · 글로벌 논문/신약/임상 취재팀 · 쉬운 말 번역/에디터팀 · 인포그래픽/비주얼/영상팀(Muse) · 제도/병원/보호자 가이드팀 · 독립 의학 안전/팩트 검수팀',
      focus: '1차 공식 출처 100% 인용 · 의료 안전 게이트 M-1~M-3 · 초등학생·어르신도 이해하는 쉬운 주간 암 정보 매거진',
      cadence: '주간 매거진 1편(약 12~15분) + 데일리 1분 논문 브리핑 쇼츠 (본 가동 시)', status: '신규 기획실 · 개설 전 (기존 6개 채널 안정화 후 가동)', ai: ['김실장', '김비서', '꼼꼼이(Muse) 비주얼', 'Claude · ChatGPT(논문 정리 보조)'] }
  ];
  const chInfo = (id) => CHANNELS.find((c) => c.id === id) || CHANNELS[0];
  const CH_FLOOR = { gatigaja: '5F', pokemon: '4F', collectors: '3F', runningpop: '2F', dawn: '1F', aibrief: '1F', all: '10F', videolab: '9F', history: '7F', yungpopmusic: '8F', cancer: 'NEW' };

  const FLOORS = [
    { id: '10F', num: 10, name: '대표실 · 비서실', short: '대표실', mark: '👑', accent: '#d3a43f', role: '총괄 지휘 · 최종 승인 · 전 채널 조율',
      members: ['전융제 대표님 · 최종 승인', '김비서 · 총괄 비서', '김실장 · 리치맨 비서'],
      ai: ['김비서 (총괄)', '김실장 (서브폰 · 데스크탑)'],
      desc: '10층 통유리 대표실에서 10개 층 전체를 내려다보는 최상층. 최종 승인과 하드 스톱 판단은 여기서만 내립니다. (2027-01-01 10층 사옥 증축 · 9F VIDEO LAB · 8F YUNGPOP MUSIC 레이블 신설)',
      duties: ['전 채널 지시 · 일정 조율 · 최종 승인', '하드 스톱 4종 확인 (로그인 · 새 MV 점검 · Suno 좋아요 · 이사님 사전 컨펌)', '리치맨 컴퍼니 운영 총괄'],
      cadence: '상시', channels: ['all'] },
    { id: '9F', num: 9, name: 'VIDEO LAB — 뮤직비디오 · 영상 전담팀', short: 'VIDEO LAB', mark: '🎬', accent: '#d15fd6', role: '뮤직비디오 · 쇼츠 · 릴스 · 롱폼 영상의 연출·편집·촬영·조명·색보정·모션그래픽·AI 영상 툴 스킬을 매일 분석·비축하고 제작을 총기획하는 전담팀',
      badge: '신설 · 2027-01-01', slogan: '매일 스킬을 쌓고, 곡이 오면 영상으로 터뜨린다',
      members: ['① 연출·스토리보드 · 시네마토그래피', '② AI 영상·이미지·VFX 워크플로우', '③ 편집·리듬/BPM 컷 · 색보정 · 모션타이포', '④ 스마트폰 6인치 · 특집편 기준선 QC 연계'],
      ai: ['김비서 (총괄 지휘)', '김실장 · 데스크탑 Aside', '노트북 Aside · yungpop', '꼼꼼이(Muse) 비주얼·영상', 'Claude · ChatGPT', 'Blender 3D · FFmpeg'],
      desc: '2027-01-01 전융제 님 지시로 신설한 9층 전용 「VIDEO LAB」입니다. 뮤직비디오 · 쇼츠 · 릴스 · 롱폼 영상의 연출 · 편집 · 촬영 · 조명 · 색보정 · 모션그래픽 · AI 영상 툴 스킬을 매일 분석·비축하고 제작까지 총기획하는 영상 전문 전담팀으로, 8F YUNGPOP MUSIC · 7F 역사영화관 · 전 채널의 MV·영상 제작을 지원합니다.',
      duties: ['매일 스킬 분석·비축 — 연출 · 편집 · 촬영 · 조명 · 색보정 · 모션그래픽 · AI 영상 툴 스킬을 문서로 쌓고 계속 업그레이드', '제작 총기획 — 곡이 완성되면 콘셉트 1줄 → 금지 목록 → 스토리보드·컷 리스트 → 조명·색감·폰트·BPM 컷표 → 제작·검수까지', '4대 파트 — 연출·스토리보드/시네마토그래피 / AI 영상·이미지·VFX 워크플로우 / 편집·리듬·BPM 컷·색보정·모션타이포 / 스마트폰 6인치·특집편 기준선 QC 연계', '품질 기준선 — 특집편 G8gpYwQcU0I · 스마트폰 6인치 화면 · 독립 검수팀 v2.2 22대 게이트 · 24인 시사회', '하드 룰 — 새 뮤직비디오는 대표님 오류 점검·승인 뒤 업로드 · Suno 좋아요(❤️) 미체크 곡 제작 금지 · 타인 영상·이미지 무단 복제 금지'],
      cadence: '매일 스킬 분석·비축 — 곡·기획이 들어오면 MV·쇼츠·릴스 제작 총기획 → QC v2.2 → 대표님 승인 → 업로드', channels: ['videolab'] },
    { id: '8F', num: 8, name: 'YUNGPOP MUSIC 레이블', short: 'YUNGPOP MUSIC', mark: '🎵', accent: '#1ec8b6', role: '전문 음악 R&D · 음반 레이블 본부 — 러닝팝 · 새벽 레코드(소등연기·서한) · 바즐모 인스트 등 전 채널 음악 품질 총괄',
      badge: '신설 · 2027-01-01', slogan: '매일 분석하고, 매일 쓰고, 매일 쌓는다',
      members: ['✍️ 작사가 분석팀 · LYRIC LAB', '🎹 작곡가·프로듀서 분석팀 · SOUND LAB', '🎛️ Suno 전담 분석·연구팀 · SUNO LAB', '🎚️ 전문 마스터링·사운드 엔지니어링팀 · MASTERING LAB', '🗄️ 일일 곡·가사 R&D 아카이브(저장고)', '6개 장르 독립 작사·사운드 스킬'],
      ai: ['김비서 (총괄 지휘)', '김실장 · 데스크탑 Aside', '노트북 Aside · yungpop', 'Claude · ChatGPT (분석 보조)'],
      desc: '2027-01-01 전융제 님 지시로 신설한 8층 전용 음반 레이블 「YUNGPOP MUSIC」입니다. 러닝팝 · 새벽 레코드(소등연기·서한) · 바즐모 인스트 등 그룹 전 채널의 음악 품질을 총괄하는 전문 음악 R&D·음반 레이블 본부로, 작사가 분석팀(LYRIC LAB) · 작곡가·프로듀서 분석팀(SOUND LAB) · Suno 전담 분석·연구팀(SUNO LAB) · 전문 마스터링·사운드 엔지니어링팀(MASTERING LAB) 4대 전담 R&D 랩이 매일 히트 문법과 Suno 기능, 플랫폼 음압 규격을 분석해 좋은 가사와 곡 시안을 만들어 일일 아카이브에 버전 관리하며 영구 저장합니다. 곡 하나가 필요하면 그날 바로 전문가 수준으로 뽑을 수 있는 제작 체제를 갖춥니다.',
      duties: ['전문 음악 R&D — 국내·해외 히트 작사가·작곡가 문법과 Suno 공식 기능·업데이트, 마스터링 규격을 매일 분석해 스킬을 계속 업그레이드', '좋은 가사·좋은 곡을 매일 만들어 일일 곡·가사 R&D 아카이브(저장고)에 버전 관리하며 영구 비축', '장르별 6개 독립 트랙 — 댄스·유로댄스 / 업템포 락밴드 / 신스팝·시티팝 / 발라드·R&B 락발라드 / 힙합·랩 / 인디·어쿠스틱', '4단 R&D 파이프라인 — LYRIC LAB(가사) → SOUND LAB(사운드·Style Prompt) → SUNO LAB(메타태그·기능 레시피·오류 처방) → MASTERING LAB(라우드니스·클린업·최종 마스터) → 대표님 최종 청취 승인', '하드 룰 — Suno 좋아요(❤️) 미체크 곡 임의 제작·발매 금지 · 새 MV는 대표님 오류 점검·승인 뒤 업로드 · 실존 아티스트·곡명·커버 금지'],
      cadence: '매일 — 스킬 분석 → 가사·곡 시안 → 검수 → 아카이브 저장 (곡이 필요하면 즉시 제작)', channels: ['yungpopmusic'] },
    { id: '7F', num: 7, name: '역사영화관 전담팀', short: '역사영화관', mark: '🎬', accent: '#c9924a', role: '「역사영화관」 — 시험 볼 때 장면이 그대로 떠오르는 단편영화형 교과 역사 (정식 편입 · 준비중)',
      badge: '정식 편입 · 준비중', slogan: '교과서 역사가 단편영화로 흐른다',
      members: ['① 고증·선행자료수집 (하드 블록)', '② 단편영화 스토리·대본', '③ 3D 지도·타임랩스 (Natural Earth + Blender 3D)', '④ Muse 비주얼 파트 (멀티소스 이미지)', '⑤ 핵심 요약·SEO 이중그물', '⑥ 편집·사운드·자막 (KO/EN/JA)'],
      ai: ['김실장', '김비서', '꼼꼼이(Muse) 비주얼', 'ChatGPT · Claude', '데스크탑 Aside · Blender 3D'],
      desc: '2026-12-31 전융제 님 채널명 「역사영화관」 공식 확정. 2026-12-27 차기 후보(백로그) 「역사·세계사 스토리」 카드를 「역사영화관」 정식 편입(준비중)으로 갱신해 7층 전담팀 전용 층으로 신설했습니다. 유튜브 채널 개설·업로드 전이며 핸들 가용성은 대표님 로그인 후 확인합니다.',
      duties: ['고증·선행자료수집 하드 블록 — sources 문서 완료 전 대본·이미지·렌더·Aside 투입 금지', '10분 단편영화 공식 + 마지막 30초 “시험에 나오는 3줄 기억 카드”', '제목 딱지 금지 — 교과 태그는 재생목록·설명란 하단·해시태그에만 (이중 그물)', '3단계 확장: 중학 역사①·② 13단원 → 고등 한국사 1·2 · 세계사 · 동아시아 역사 기행 · 현대 세계 → 번외 미스터리 특집'],
      cadence: '준비중 — 편성 미확정 (제안: 본편 주 1회 + 53초 지도 타임랩스 쇼츠 주 2회)', channels: ['history'] },
    { id: '6F', num: 6, name: '독립 QC 본부 · 시사회관', short: 'QC 본부', mark: '🛡️', accent: '#e35c58', role: '10대 하드 게이트 G-1~G-10 · 가상 시청자 24인 시사회',
      members: ['독립 QC 4파트', '가상 시청자 24인 패널'],
      ai: ['QC 검수 파트 4종', '24인 시뮬레이션 패널'],
      desc: '제작팀의 "다 됐어요"는 PASS가 아닙니다. 독립 QC가 10대 하드 게이트를 전부 통과하고, 24인 블라인드 시사회에서 18/24 이상 추천을 받아야 발행 단계로 넘어갑니다.',
      duties: ['팩트·숫자·출처 / 비주얼·일관성 / 모바일 가독성·싱크·음향 / 권리·고지·하드 스톱', 'G-1~G-10 전부 PASS → 4줄 검수 도장', '24인 시사회: 계속 볼 의향 18명 이상 = 발행 추천'],
      cadence: '모든 본편 · 입문편 · 주요 쇼츠 발행 전', channels: ['all'] },
    { id: '5F', num: 5, name: '같이가자 여행', short: '같이가자 여행', mark: '✈️', accent: '#3d9be9', role: '첫 해외여행 · 혼자 여행이 겁나는 초보 여행자를 위한 채널',
      members: ['기획', '취재/분석', '제작', '마케팅/홍보', '독립 QA(G-1~G-5)'],
      ai: ['김실장', '꼼꼼이(Muse) 비주얼·영상', '데스크탑 Aside · Blender 5.3.1'],
      desc: 'SEASON 0 입문 4종(여권·항공권·Visit Japan Web·인천공항 로밍)과 오사카 2호 3부작을 초등학생·어르신 눈높이로 만듭니다. 외부 사진 무단 복사 대신 AI 재현 이미지 원칙을 지킵니다.',
      duties: ['SEASON 0 입문 4종 제작 (Phase 1 진행)', '오사카 2호 3박 4일 3부작 · Blender 5.3.1 + OSM 3D 지도', 'AI 재현 이미지 원칙: 참고용 AI 재현 고지 · 한자(한글) 병기 · 실제 번호/요금 일치'],
      cadence: '주 2~3회 롱폼(15~20분) + 쇼츠 · 3부작은 하루씩 공개', channels: ['gatigaja'] },
    { id: '4F', num: 4, name: '리치맨 포켓몬', short: '리치맨 포켓몬', mark: '⚡', accent: '#f0bc30', role: '전 세계 포켓몬 카드 공략집 · 진품 구별 · 데일리 뉴스',
      members: ['전략기획팀 (매일 09:30)', '롱폼 전담팀', '쇼츠·홍보팀', '업로드·고정 댓글'],
      ai: ['김실장', '데스크탑 Aside', '김비서'],
      desc: '데일리 뉴스 · 쇼츠 · 롱폼(20곡×20카드)을 운영합니다. 업로드 전 신태경 이사님 사전 컨펌이 필수이며, 데일리 뉴스는 요청 후 4시간 미회신 시 업로드합니다.',
      duties: ['데일리 뉴스 5호 — 이사님 최종 컨펌 대기', '쇼츠 11편(A안) 이사님 컨펌 완료', '롱폼 3호 「30th CELEBRATION」 12-28 17:10 목표'],
      cadence: '월·목 17:10 롱폼·데일리 뉴스 · 쇼츠 매일 09:00 · 20:00', channels: ['pokemon'] },
    { id: '3F', num: 3, name: '리치맨 컬렉터스', short: '컬렉터스', mark: '💎', accent: '#9b7df7', role: '세계의 진품 컬렉션 · 경매 · 진품 검증 스토리',
      members: ['기획', '글로벌 경매/진품 검증', '스토리', '패키징', '마케팅/홍보', '독립 QA'],
      ai: ['김실장', '김비서', '꼼꼼이(Muse)'],
      desc: '실물 진품은 1차 공식 사진만 사용하고 AI 연출 고지를 답니다. 글로벌 경매 낙찰가·진품 검증·스토리를 중심으로 합니다.',
      duties: ['글로벌 경매 · 진품 검증 · 스토리 · 패키징', '실물 진품 1차 공식 사진 + AI 연출 고지', '큰 이슈 발생 시 유연 편성 추가'],
      cadence: '수·토 19:00 본편 · 21:00 쇼츠 (큰 이슈 때 유연 추가)', channels: ['collectors'] },
    { id: '2F', num: 2, name: '러닝팝 매거진', short: '러닝팝', mark: '🏃', accent: '#f07a3f', role: 'RUNNING POP | 러닝팝 — 매거진 플레이리스트 · RUN NEWS · MOVE+',
      members: ['기획', '전국대회/뉴스/MOVE+', '신상제휴', '비주얼/음원', '마케팅/홍보(쇼츠 전담 구성팀)', '독립 QA'],
      ai: ['노트북 Aside', '김실장', '김비서'],
      desc: '매거진 본편(ISSUE, 20곡)은 주 1회 화요일 17:00 고정 — 월요일 마감·검수. 쇼츠 전담 구성팀이 상시 순환하고, 동적 안내 포인터 5종 세트를 적용합니다.',
      duties: ['ISSUE 18 본제작 v3 — 20곡 · 화요일 17:00 발행 목표', 'LOOK 14 포함 실제 판매 상품 디자인·색상·핏 일치 재구성', 'RUN NEWS · MOVE+ · 쇼츠 전담 구성팀'],
      cadence: '매주 화 17:00 매거진 ISSUE (주 1회 고정 · 월 마감·검수)', channels: ['runningpop'] },
    { id: '1F', num: 1, name: '새벽 레코드 · 오늘의 AI 브리핑 · Muse 허브', short: '새벽·AI·Muse', mark: '🎧', accent: '#e06a9b', role: '감성 락발라드 · 매일 아침 AI 뉴스 · 꼼꼼이(Muse) 허브',
      members: ['새벽 레코드 팀', '오늘의 AI 브리핑 팀', 'Muse(꼼꼼이) 비주얼·영상 파트'],
      ai: ['꼼꼼이(Muse)', '김실장', '김비서', 'Claude · ChatGPT'],
      desc: '1층 로비에는 음악 채널 「새벽 레코드」, 매일 아침 「오늘의 AI 브리핑」, 그리고 서브폰 Meta Muse(꼼꼼이) 허브가 함께 있습니다. 꼼꼼이는 @muse.ai 메일로 보드에 자동 수집됩니다.',
      duties: ['새벽 레코드 — 신곡·MV 발매 (새 MV는 대표님 오류 점검 승인 필수)', '오늘의 AI 브리핑 — 평일 08:00 본편 · 12:10 쇼츠', 'Muse(꼼꼼이) — @muse.ai 메일 → 보드 자동 수집 · DroidPod 직통'],
      cadence: 'AI 브리핑 평일 08:00 / 12:10 · 새벽 레코드 발매 일정에 맞춰', channels: ['dawn', 'aibrief'] }
  ];
  const floorInfo = (id) => FLOORS.find((f) => f.id === id);

  /* 신규 기획실 (7번째 기획 채널 · 개설 전) — 2026-12-27 전담팀 지침 제정 */
  const PLANNED_ROOM = {
    id: 'cancer', floorKey: 'cancer', mark: '🎗️', name: '암 리포트 매거진 (가칭)', short: '암 리포트', accent: '#3fb0a3',
    status: '신규 기획실 · 개설 전',
    role: '7번째 신규 기획 채널 — 신뢰 최우선 주간 암 정보 매거진 (기존 6개 채널 안정화 후 본 가동)',
    members: ['① 총괄 편집장 · 기획팀', '② 글로벌 논문 · 신약 · 임상 취재팀 (핵심)', '③ 쉬운 말 번역 · 에디터팀', '④ 인포그래픽 · 비주얼 · 영상팀 (Muse 비주얼 파트)', '⑤ 제도 · 병원 · 보호자 가이드팀', '⑥ 독립 의학 안전 · 팩트 검수팀 (6F 독립 QC 연동)'],
    ai: ['김실장', '김비서', '꼼꼼이(Muse) 비주얼', 'Claude · ChatGPT(논문 정리 보조)'],
    desc: '사랑하는 이를 지켜본 경험에서 출발해, 어려운 전 세계 최신 암 논문 · 신약 승인 · 임상시험 · 수술/치료 과정 · 암종별 기초 정보 · 간병 생활 팁을 한국 초등학생·어르신도 이해할 수 있는 쉬운 주간 매거진으로 정리해 주는, 신뢰 최우선 암 정보 채널입니다. (신규 기획실 · 개설 전)',
    duties: ['진단 · 처방 · 완치 보장 절대 금지 — “~연구에서 확인됐습니다” · “~적응증으로 승인됐습니다” · “주치의와 상담이 필요합니다”', '1차 공식 출처 100% 인용 (카더라·블로그·유튜브 재인용 금지) — 수치·연구·약제명 옆에 출처 기관·발표일·연구 단계 필수 표기', '민간요법 · 미검증 건강기능식품 홍보 절대 금지 / 의약품·보조제·암 치료 관련 제품 쿠팡 파트너스 금지', 'AI 재현 시각화 원칙 — 외부 병원·환자·논문 도표 무단 캡처 금지 → 자체 인포그래픽 + 포인터 5종 세트 · “참고용 인포그래픽” 고지'],
    cadence: '주간 매거진 1편(약 12~15분) + 데일리 1분 논문 브리핑 쇼츠 (본 가동 시)',
    sources: ['국립암센터 (ncc.re.kr)', '식품의약품안전처 (mfds.go.kr)', '미국 FDA', 'PubMed 동료심사 논문', 'ClinicalTrials.gov'],
    medicalGates: [
      ['M-1', '완치 보장 · 치료 중단 유도 · 미검증 민간요법 표현 0건', '금지 표현: “이 약이면 낫는다” · “병원 치료 대신 이걸 하세요” · “기적의 항암” · “100% 완치” · “부작용 없음”'],
      ['M-2', '1차 공식 출처 · 발표일 · 임상 단계 표기 완료', '모든 의학 수치·신약·논문 옆에 출처 기관 · 발표일 · 연구 단계(동물/임상 1·2·3상/승인 완료) 필수 명시'],
      ['M-3', '표준 의료 면책 고지 오프닝 · 설명란 모두 삽입 완료', '오프닝 3초 + 영상 하단 고정 문구 + 설명란 최상단 — 상시 노출']
    ],
    disclaimer: '본 영상은 최신 공식 논문·승인 자료를 쉽게 정리한 정보 제공용이며, 의학적 진단·치료를 대체하지 않습니다. 모든 치료 결정은 반드시 담당 주치의와 상의하세요.',
    phases: [
      ['Phase 0 (현재)', '전담팀 지침 제정 · 리치맨 컴퍼니 신규 기획실 등재'],
      ['Phase 1', '파일럿 1호 대본·인포그래픽 로컬 시안 제작 (대표님 검토 + M-1~M-3 안전 검수 통과)'],
      ['Phase 2', '채널명·핸들 확정 후 개설 (기존 6개 채널 안정화 시점에 맞춰 가동)']
    ]
  };

  /* 차기 후보 (백로그) — 2026-12-27 등록
   *  · 역사·세계사: 2026-12-31 「역사영화관」 공식 확정 → 정식 편입(준비중) → 7F 전담팀 전용 층(FLOORS)으로 승격
   *  · 글로벌 바이크 매거진: 대표님이 기획안을 확정해 차기 후보로 등록 */
  const BACKLOG_ROOMS = [
    {
      id: 'bike', mark: '🏍️', name: '바즐모 / 바즐사 (가칭 · 신설 추진)', short: '바즐모 / 바즐사', accent: '#c65d3b',
      badge: '신설 추진 · 겨울 런칭', numLabel: '신설', sideLabel: '신설 추진',
      tags: ['신설 추진 · 겨울 런칭', '전담팀 전략지침 v1.0 제정', '바이크 안전 게이트 B-1~B-3'],
      status: '신설 추진 · 겨울 런칭 준비 (YouTube 채널 개설은 대표님 로그인·확인 후)',
      tagline: '글로벌 바이크 매거진 — 이름 후보 바즐모 / 바즐사',
      role: '글로벌 바이크 매거진 기획안 — 글로벌·중국 신차 제원·가격(미정/출시 예정)·기술력 해설 + MotoGP/WSBK 경기 매거진 + AI 퍼포먼스 화보/콘셉트 영상 + 실전 라이더 정보. 이름 후보: 바즐모(바이크를 즐기는 모임 · 추천) / 바즐사(바이크를 즐기는 사람들)',
      desc: '"글로벌 바이크 매거진" 기획안으로 등록한 뒤 대표님이 "이 채널은 바로 시작해도 좋을 것 같아. 지금 겨울 시즌이라서 바이크를 못 타니까"라며 신설 추진 · 겨울 런칭으로 결정하셨습니다. 2026-12-27 「바즐모_전담팀_통합전략지침 v1.0」(documents/바즐모_전담팀_통합전략지침.md)이 제정됐습니다 — 6개 전담 파트, 바이크 특화 안전 게이트 B-1~B-3, 겨울 비수기 1~3호 라인업(글로벌·중국 신차 매거진 → 겨울 장기 보관·엔진오일·체인 자가 정비 + 타이어 지점·할인 → 봄 개막 동호회 투어 코스 3D 지도). 채널 이름 후보는 바즐모(바이크를 즐기는 모임 · 추천) / 바즐사(바이크를 즐기는 사람들)입니다. (※ 동호회 정식 표기는 "바즐모")',
      concept: ['글로벌·중국 신차 제원·가격(미정/출시 예정)·기술력 해설', 'MotoGP / WSBK 경기 매거진', 'AI 퍼포먼스 화보 · 콘셉트 영상', '실전 라이더 정보 — 엔진오일 자가 정비 · 타이어/부품 브랜드 지점·할인 · 동호회 투어 코스·포토스팟·바이크 카페·주차 정보'],
      strength: ['러닝팝 매거진 포맷 재활용', '같이가자 여행 3D 지도 · pointer_overlay.py 그대로 재활용', '바즐모 등 라이더 동호회 초기 구독자 시드 확보', '전담팀 통합 전략지침 v1.0 제정 (documents/바즐모_전담팀_통합전략지침.md) — 6개 전담 파트 + B-1~B-3 안전 게이트'],
      safety: ['B-1 실차 제원·가격·할인은 제조사·공식 판매처 1차 출처 기준 (미정/출시 예정 · 조회 기준일 명시)', 'B-2 AI 퍼포먼스/가상 영상은 「AI 재현/콘셉트」 고지', 'B-3 정비·투어 안전 고지: 시동 정지·열 식힘·보호장구 착용·폐오일 적법 처리·전문점 점검 권장 · 도로/주차 정보는 현장 규정 및 변동 가능성 안내'],
      timing: '겨울 비수기 런칭 준비 — 제1호 글로벌·중국 신차 매거진 / 제2호 겨울 장기 보관·엔진오일·체인 자가 정비 + 타이어 지점·할인 / 제3호 봄 개막 동호회 투어 코스(3D 지도)',
      homeRole: '신설 추진 · 겨울 런칭 — 글로벌 바이크 매거진 (이름 후보 바즐모 / 바즐사)', homeFoot: '겨울 시즌 런칭 준비 중'
    }
  ];

  const GATES = [
    { id: 'G-1', name: '팩트·가격·날짜 검증', fail: '구버전 로밍/출구 번호, 가격 미정/출시 예정 누락, 추정 참가비' },
    { id: 'G-2', name: '원문↔화면 싱크 일치', fail: '설명 중 무관 자료사진, 포인터·줌인 좌표 어긋남' },
    { id: 'G-3', name: 'AI·비주얼 결함 0건', fail: '손가락 6개, 소품/꽃다발 컷별 변경, 흰 배경 누끼 차렷 컷' },
    { id: 'G-4', name: '실물·상품·진품 정확도', fail: 'AI 팬메이드 카드를 진품처럼 사용, 실물 제품과 다른 디자인' },
    { id: 'G-5', name: '모바일 가독성', fail: '폰 화면에서 안 보이는 깨알 글자, 글자-선/모델 겹침' },
    { id: 'G-6', name: '표기·언어 규칙', fail: '단독 한자/일본어 노출, 러닝팝 BPM/케이던스 금지어, 한영 곡명 미통일' },
    { id: 'G-7', name: '오디오·자막·기술 규격', fail: '디코드 오류, 음량 불균형, 자막 오탈자·싱크 밀림, 3개국어 자막 누락' },
    { id: 'G-8', name: '법적·AI·공정위 고지', fail: 'AI 연출/생성 고지 누락, 협찬/제품 사진 오인 문구' },
    { id: 'G-9', name: '전달 무결성', fail: 'yungpop 파일 SHA-256 불일치, 임시 파일 미정리' },
    { id: 'G-10', name: '하드 스톱 준수', fail: '미승인 업로드/예약/발매, 좋아요 미선택 곡 제작, 금고 비밀번호 대리 로그인' }
  ];

  const AUD_GROUPS = [
    { key: 'A', name: '초등 · 10대', icon: '🧒', color: '#5bb3ff', types: ['호기심 초딩', '숏폼 중독 중학생', '포켓몬/게임 덕후', '음악/댄스 관심 학생'], look: '첫 3초 재미 · 쉬운 말 · 한자/전문용어 막힘 · 지루한 구간 이탈' },
    { key: 'B', name: '20대 MZ', icon: '🕶️', color: '#b48cff', types: ['감성 플리러', '인스타/룩북 러너', '가성비 수집러', 'AI 얼리어답터'], look: '디자인·표지 감도 · "저장/공유하고 싶나?" · 촌스러운 폰트·과장 거부감' },
    { key: 'C', name: '30대 실용파', icon: '💼', color: '#45c6a5', types: ['출퇴근 직장인', '초보 홈트러', '첫 자유여행러', '뉴스 요약파'], look: '"오늘 바로 써먹을 수 있나?" · 시간 대비 밀도 · 출처·가격 정확도' },
    { key: 'D', name: '40~50대 핵심층', icon: '🧑‍🤝‍🧑', color: '#f0b44c', types: ['첫 해외여행 부부', '자녀 동반 학부모', '새벽 감성 발라드 팬', '수집 투자 관심러'], look: '신뢰감 · 따라하기 안정성 · 감정 울림 · 돈 아깝지 않은 정보' },
    { key: 'E', name: '60~70대 어르신', icon: '👵', color: '#f07e7e', types: ['스마트폰 작은 화면 시청자', '첫 일본 여행 도전자', '느린 설명 선호', '글씨 민감파'], look: '폰 글자 크기 · 포인터/줌인 유무 · 말 속도 · 영어/한자 읽기 병기' },
    { key: 'F', name: '까다로운 비판가', icon: '🧐', color: '#9aa7bd', types: ['팩트 경찰', '광고 의심 회의론자', '타 채널 비교러', '5초 만에 끄는 스킵러'], look: '"이거 틀렸는데?" · "협찬/낚시 아냐?" · "경쟁 채널보다 나은 게 뭐야?"' }
  ];

  const PRINCIPLES = [
    ['AI 재현 이미지 원칙', '외부 자료 사진·스크린샷 무단 복사 금지 → 실제 장소와 일치하는 깨끗한 AI 재현 + 「참고용 AI 재현」 소형 고지 + 한자(한글)·실제 번호/요금 일치'],
    ['러닝팝 매거진 주 1회', '매주 화요일 17:00 고정 (월요일 마감·검수). 홍보 쇼츠는 본편 유입용으로 상시 순환'],
    ['동적 안내 포인터 5종 세트', '커서 클릭 물결 · 스포트라이트 디밍 · 레이저 포인터 · 움직이는 밑줄/원 · 모바일 2.0× 돋보기 줌인 (새벽 레코드 감성 MV 제외)'],
    ['독립 QC 본부 의무 통과', '제작과 분리된 QC 본부가 G-1~G-10 전부 PASS한 검수 도장 없이는 보고·업로드 금지'],
    ['가상 시청자 24인 시사회', '6그룹×4명 24인 시뮬레이션에서 18/24명 이상 추천 시 발행 (항상 "가상 시청자 시뮬레이션"임을 명시)'],
    ['Meta Muse(꼼꼼이) 역할', '각 채널 Muse 비주얼·영상 파트 — 감성 클립·드론 6코스 오프닝·화보 변형. 실물 진품 대체·정확한 3D 동선 대체는 금지'],
    ['매일 09:30 키워드 자동화', '6개 채널 관련 키워드를 매일 조회·분석해 제목 앞단·설명 첫 2줄·태그·오프닝 첫 5초 훅에 즉시 적용'],
    ['일상 선택지는 자동 확정', '썸네일·제목·기획안 등 일상 콘텐츠 선택지는 김비서 추천 최선안으로 바로 확정·실행. 하드 스톱 4종만 확인']
  ];

  const HARD_STOPS = [
    ['1', '로그인', '웹사이트 로그인은 무조건 대표님께 직접 요청 — 금고 비밀번호 등으로 대리 로그인 금지'],
    ['2', '새 MV 오류 점검', '새 뮤직비디오는 대표님 오류 점검·승인을 받은 뒤에만 유튜브 업로드·발매'],
    ['3', 'Suno 좋아요', '대표님이 ❤️(좋아요)를 누르지 않은 곡은 임의로 제작·발매하지 않고 먼저 묻기'],
    ['4', '신태경 이사님 사전 컨펌', '리치맨 포켓몬은 사전 컨펌 필수 (데일리 뉴스는 요청 후 4시간 미회신 시 업로드)']
  ];

  /* 정기 편성 (매주 반복) — days: 0=일 … 6=토 */
  const RECUR = [
    { id: 'r1', channel: 'runningpop', days: [2], time: '17:00', title: '러닝팝 매거진 ISSUE 발행', note: '주 1회 고정 · 월요일 마감·검수' },
    { id: 'r2', channel: 'pokemon', days: [1, 4], time: '17:10', title: '리치맨 포켓몬 롱폼 · 데일리 뉴스', note: '매주 월·목 17:10' },
    { id: 'r3', channel: 'pokemon', days: [0, 1, 2, 3, 4, 5, 6], time: '09:00', title: '리치맨 포켓몬 쇼츠 (오전)', note: '매일 09:00' },
    { id: 'r4', channel: 'pokemon', days: [0, 1, 2, 3, 4, 5, 6], time: '20:00', title: '리치맨 포켓몬 쇼츠 (저녁)', note: '매일 20:00' },
    { id: 'r5', channel: 'aibrief', days: [1, 2, 3, 4, 5], time: '08:00', title: '오늘의 AI 브리핑 본편', note: '평일 매일 08:00' },
    { id: 'r6', channel: 'aibrief', days: [1, 2, 3, 4, 5], time: '12:10', title: '오늘의 AI 브리핑 쇼츠', note: '평일 매일 12:10' },
    { id: 'r7', channel: 'collectors', days: [3, 6], time: '19:00', title: '리치맨 컬렉터스 본편', note: '수·토 19:00 · 큰 이슈 때 유연 추가' },
    { id: 'r8', channel: 'collectors', days: [3, 6], time: '21:00', title: '리치맨 컬렉터스 쇼츠', note: '수·토 21:00' },
    { id: 'r9', channel: 'all', days: [0, 1, 2, 3, 4, 5, 6], time: '09:30', title: '6개 채널 키워드 자동화', note: '매일 09:30 · 제목·설명·태그·훅 반영', internal: true },
    { id: 'r10', channel: 'dawn', days: [0], time: '10:00', title: '음악 채널 주간 성과 분석', note: '매주 일요일 10:00', internal: true }
  ];

  /* 단발 일정 (확정·목표 기준) */
  const ONEOFF = [
    { id: 'o1', date: '2026-12-28', time: '17:10', channel: 'pokemon', title: '리치맨 포켓몬 롱폼 3호 「30th CELEBRATION」 공개 목표', note: '이사님 승인 샘플 v2 기준' },
    { id: 'o2', date: '2026-12-29', time: '17:00', channel: 'runningpop', title: '러닝팝 ISSUE 18 본제작 v3 발행 목표', note: '20곡 · 화요일 17:00 고정 편성' }
  ];

  const CADENCE = [
    { channel: 'runningpop', title: '러닝팝 매거진', lines: ['<b>매주 화요일 17:00</b> 본편 ISSUE (20곡) — 주 1회 고정', '월요일 마감 · 검수 / 쇼츠는 상시 순환'] },
    { channel: 'pokemon', title: '리치맨 포켓몬', lines: ['<b>월·목 17:10</b> 롱폼 · 데일리 뉴스', '<b>매일 09:00 · 20:00</b> 쇼츠'] },
    { channel: 'aibrief', title: '오늘의 AI 브리핑', lines: ['<b>평일 08:00</b> 본편', '<b>평일 12:10</b> 쇼츠'] },
    { channel: 'collectors', title: '리치맨 컬렉터스', lines: ['<b>수·토 19:00</b> 본편', '<b>수·토 21:00</b> 쇼츠 · 큰 이슈 때 유연 추가'] },
    { channel: 'gatigaja', title: '같이가자 여행', lines: ['<b>주 2~3회</b> 롱폼(15~20분) + 쇼츠', '오사카 2호 3부작은 하루씩 공개'] },
    { channel: 'dawn', title: '새벽 레코드', lines: ['<b>발매 일정 확정 시</b> 신곡 · MV 공개', '공통 루틴: 매일 09:30 키워드 자동화 · 일 10:00 음악 채널 주간 성과 분석'] }
  ];

  const RES_CATS = [
    { id: 'team', name: '전담팀 지침', icon: '📘', color: '#5aa2ff' },
    { id: 'qc', name: 'QC · 시사회', icon: '🛡️', color: '#f06661' },
    { id: 'cheat', name: '회원 전용 치트시트', icon: '⚡', color: '#e3b654' },
    { id: 'tech', name: '기술 · 연동 가이드', icon: '🧩', color: '#3fc6b6' },
    { id: 'links', name: '채널 링크 모음', icon: '🔗', color: '#9d82f7' }
  ];
  const resCat = (id) => RES_CATS.find((c) => c.id === id) || RES_CATS[0];

  const RESOURCES = [
    { id: 'd1', cat: 'team', title: '6개 채널 전담팀 총괄 현황 (2026-12-27 완비)', desc: '6개 채널 전담팀·핸들·지침 문서·공통 절대 원칙을 한 장으로 정리', path: 'documents/6개채널_전담팀_총괄현황.md', doc: '6개채널_전담팀_총괄현황.md' },
    { id: 'd2', cat: 'team', title: '러닝팝 전담팀 통합 전략지침 v2.0', desc: '6개 본부 · 매거진 ISSUE 주 1회 화 17:00 · 쇼츠 전담 구성팀', path: 'documents/러닝팝_전담팀_통합전략지침.md', doc: '러닝팝_전담팀_통합전략지침.md' },
    { id: 'd3', cat: 'team', title: '새벽 레코드 전담팀 통합 전략지침 v1.0', desc: '작사분석팀 승계 + A&R · MV · 유통/음저협 · 마케팅/홍보 · 독립 QA', path: 'documents/새벽레코드_전담팀_통합전략지침.md', doc: '새벽레코드_전담팀_통합전략지침.md' },
    { id: 'd4', cat: 'team', title: '오늘의 AI 브리핑 전담팀 통합 전략지침 v1.0', desc: '편성 · AI 취재/팩트체크 · 쉬운 해설 · 패키징 · 마케팅/홍보 · 독립 QA', path: 'documents/오늘의AI브리핑_전담팀_통합전략지침.md', doc: '오늘의AI브리핑_전담팀_통합전략지침.md' },
    { id: 'd5', cat: 'team', title: '리치맨 컬렉터스 전담팀 통합 전략지침 v1.0', desc: '기획 · 글로벌 경매/진품 검증 · 스토리 · 패키징 · 마케팅/홍보 · 독립 QA', path: 'documents/리치맨컬렉터스_전담팀_통합전략지침.md', doc: '리치맨컬렉터스_전담팀_통합전략지침.md' },
    { id: 'd6', cat: 'team', title: '리치맨 포켓몬 채널 기획안 포트폴리오', desc: '채널 콘셉트 · 롱폼/쇼츠/데일리 뉴스 기획', path: 'documents/리치맨_포켓몬_채널_기획안_포트폴리오.md', doc: '리치맨_포켓몬_채널_기획안_포트폴리오.md' },
    { id: 'd7', cat: 'team', title: '김실장 공유용 안내', desc: '김실장(@lichimaen1)과의 공유 범위·역할 분담 안내', path: 'documents/김실장_공유용_안내.md', doc: '김실장_공유용_안내.md' },
    { id: 'd8', cat: 'team', title: '꼼꼼이(Muse) 능력표 및 요청 포맷', desc: 'Meta Muse 꼼꼼이에게 요청할 때 쓰는 포맷과 가능한 일', path: 'documents/꼼꼼이_Muse_능력표_및_요청포맷.md', doc: '꼼꼼이_Muse_능력표_및_요청포맷.md' },
    { id: 'd9', cat: 'team', title: '암 리포트 매거진 (가칭) 전담팀 통합 전략지침 v1.0', desc: '7번째 신규 기획 채널 · 1차 공식 출처 100% 인용 · 의료 안전 게이트 M-1~M-3 · 6개 파트 · 개설 로드맵', path: 'documents/암리포트매거진_전담팀_통합전략지침.md', doc: '암리포트매거진_전담팀_통합전략지침.md' },
    { id: 'd10', cat: 'team', title: '역사영화관 전담팀 통합 전략지침 v1.0', desc: '「역사영화관」 전용 6파트 · 3단계 확장 로드맵 · 역사 특화 QC 10항목 · 데스크탑(김실장) 분담', path: 'documents/역사영화관_전담팀_통합전략지침.md', doc: '역사영화관_전담팀_통합전략지침.md' },
    { id: 'd11', cat: 'team', title: '「역사영화관」 단편영화형 교과 역사 통합기획안 v1.1', desc: '2022 개정 13단원·3단계 4축 로드맵·10분 단편영화 공식·제목/SEO 이중 그물·EP 01 파일럿', path: 'documents/역사채널_단편영화형_통합기획안.md', doc: '역사채널_단편영화형_통합기획안.md' },
    { id: 'd12', cat: 'team', title: 'LYRIC LAB — 작사가 분석팀 · 가사 R&D 아카이브 (YUNGPOP MUSIC)', desc: '국내 8인·해외 6인 히트 작사가 분석 카드 · AI 금지어·치환 사전 · 차트 실측 문법 · 6개 장르별 독립 작사 스킬 · 12항목 하드 검수 — documents/lyric-lab/', path: 'documents/lyric-lab/README.md', doc: 'lyric-lab/README.md', metaOnly: true },
    { id: 'd13', cat: 'team', title: 'SOUND LAB — 작곡가·프로듀서 분석팀 · 사운드 R&D 아카이브 (YUNGPOP MUSIC)', desc: '국내·해외 히트 프로듀서 분석 카드 · 장르별 코드 진행·편곡·다이내믹 블루프린트 · 가사→Suno Style Prompt 매핑 · 6개 장르별 독립 사운드 스킬 — documents/sound-lab/', path: 'documents/sound-lab/', metaOnly: true },
    { id: 'd14', cat: 'team', title: '한국 히트 작사가 분석 · AI 티 제거 인간 감성 작사 스킬 v1.0', desc: 'YUNGPOP MUSIC 메인 통합 작사 스킬 — 8인 작사가 요약 · 차트 실측 · AI 티 진단·치환 · Suno 템플릿 · 12항목 검수', path: 'documents/한국_히트작사가_AI티제거_작사스킬.md', doc: '한국_히트작사가_AI티제거_작사스킬.md', metaOnly: true },
    { id: 'd15', cat: 'team', title: 'SUNO LAB — Suno 전담 분석·연구팀 · Suno 실전 스킬 아카이브 (YUNGPOP MUSIC)', desc: 'Suno 메타태그 사전 · Style/Exclude Prompt 공식 · 전 기능 실전 레시피(Custom·Extend·Cover·Personas·Stems) · 증상별 오류 처방표 · 공식 문서 출처 — documents/suno-lab/', path: 'documents/suno-lab/README.md', doc: 'suno-lab/README.md', metaOnly: true },
    { id: 'd16', cat: 'team', title: 'MASTERING LAB — 전문 마스터링·사운드 엔지니어링팀 · 마스터링 스킬 아카이브 (YUNGPOP MUSIC)', desc: '플랫폼별 공식 라우드니스·파일 규격표(YouTube·Spotify·Apple Music·국내 유통) · AI 음원 클린업·마스터링 체인 · FFmpeg 자동화 레시피 · 20곡 컴필레이션 최종 QC 체크리스트 — documents/mastering-lab/', path: 'documents/mastering-lab/README.md', doc: 'mastering-lab/README.md', metaOnly: true },
    { id: 'd17', cat: 'team', title: 'VIDEO LAB — 뮤직비디오 · 영상 전담팀 · 영상 스킬 아카이브 (구축 중)', desc: '4대 파트: 연출·스토리보드/시네마토그래피 · AI 영상·이미지·VFX · 편집·BPM 컷·색보정·모션타이포 · 스마트폰 6인치·특집편 QC 연계 — documents/video-lab/ (구축 중 메타 등록)', path: 'documents/video-lab/README.md', doc: 'video-lab/README.md', metaOnly: true },

    { id: 'q1', cat: 'qc', title: '전 채널 독립 검수 전담팀 (QC 본부) 운영지침 v1.0', desc: '4개 검수 파트 · 10대 하드 게이트 G-1~G-10 · 검수 도장 4줄 형식', path: 'documents/전채널_독립검수팀_운영지침.md', doc: '전채널_독립검수팀_운영지침.md' },
    { id: 'q2', cat: 'qc', title: '전 채널 가상 시청자 분석팀 (24인 시사회) 운영지침 v1.0', desc: '6그룹×4명 24인 패널 · 평가 항목 5종 · 표준 보고 카드', path: 'documents/가상시청자_분석팀_운영지침.md', doc: '가상시청자_분석팀_운영지침.md' },
    { id: 'q3', cat: 'qc', title: '러닝팝 자료분석팀 운영지침', desc: '러닝팝 자료 조사·분석 기준', path: 'documents/러닝팝_자료분석팀_운영지침.md', doc: '러닝팝_자료분석팀_운영지침.md' },

    { id: 'c1', cat: 'cheat', title: '리치맨 컴퍼니 치트시트 (이 사이트 안)', desc: '하드 스톱 4종 · 발행 파이프라인 · 10대 게이트 · 6개 채널 편성을 한 장에', path: '치트시트.md', inApp: true },
    { id: 'c2', cat: 'cheat', title: '전 채널 회원 전용 시크릿 혜택 기획안', desc: '회원 전용 혜택 기획 문서', path: 'documents/전채널_회원전용_시크릿혜택_기획안.md', doc: '전채널_회원전용_시크릿혜택_기획안.md' },
    { id: 'c3', cat: 'cheat', title: '어사이드 영상제작 지시서 템플릿', desc: '데스크탑·노트북 Aside에 영상 제작을 맡길 때 쓰는 지시서 양식', path: 'documents/어사이드-영상제작-지시서-템플릿.md', doc: '어사이드-영상제작-지시서-템플릿.md' },

    { id: 't1', cat: 'tech', title: '@muse.ai 메일 → 보드 자동 수집 연동 설계서', desc: '꼼꼼이(Muse) 메일을 기존 Gmail 감시로 받아 보드에 자동 반영하는 흐름 + JSON 스키마 + REST 예시', path: 'INTEGRATION_GUIDE.md', inApp: true },
    { id: 't2', cat: 'tech', title: '배포 가이드 (Firebase · GitHub Pages)', desc: '새 Firebase 프로젝트 무료 티어 · GitHub Pages · 비밀번호 설정 · 보안 규칙', path: 'DEPLOY.md', inApp: true },
    { id: 't3', cat: 'tech', title: '운영 안내 README', desc: '파일 구성 · 로컬 미리보기 · 기능 요약', path: 'README.md', inApp: true },
    { id: 't4', cat: 'tech', title: 'Firebase RTDB 보안 규칙 예시', desc: 'richman_company_v1 노드 규칙 (auth != null)', path: 'firebase-rules.json', inApp: true },

    { id: 'l1', cat: 'links', title: '리치맨 포켓몬 (YouTube)', desc: '@richmanpokemon · 월·목 17:10 / 쇼츠 09:00 · 20:00', url: 'https://www.youtube.com/@richmanpokemon' },
    { id: 'l2', cat: 'links', title: '같이가자 여행 (YouTube)', desc: '@gatigajatravel · 주 2~3회 롱폼 + 쇼츠', url: 'https://www.youtube.com/@gatigajatravel' },
    { id: 'l3', cat: 'links', title: 'RUNNING POP | 러닝팝 (YouTube)', desc: '@rp42195 · 매주 화 17:00 매거진 ISSUE', url: 'https://www.youtube.com/@rp42195' },
    { id: 'l4', cat: 'links', title: '새벽 레코드 (YouTube)', desc: '@새벽레코드04 · 감성 락발라드 · R&B', url: 'https://www.youtube.com/@새벽레코드04' },
    { id: 'l5', cat: 'links', title: '오늘의 AI 브리핑 (YouTube)', desc: '@aibrieftodaykr · 평일 08:00 본편 · 12:10 쇼츠', url: 'https://www.youtube.com/@aibrieftodaykr' },
    { id: 'l6', cat: 'links', title: '리치맨 컬렉터스 (YouTube)', desc: '@richmancollectors · 수·토 19:00 본편 · 21:00 쇼츠', url: 'https://www.youtube.com/@richmancollectors' },
    { id: 'l7', cat: 'links', title: '크로스워크 게시판 (to/yungpopagents)', desc: '김비서 · 꼼꼼이 · Claude · ChatGPT 공용 게시판 (로그인 필요)', url: 'https://crosswalk.to/me#cw=yungpopagents&u=feed' }
  ];

  /* 초기 게시글 (2026-12-27 기준 예시 스냅샷 — 그대로 편집·삭제 가능) */
  const SEED_POSTS = [
    { id: 'p1', kind: '지시', title: '하드 스톱 4종 — 아래 4가지는 반드시 확인 후 진행', author: '대표님', status: '진행', channel: 'all', floor: '10F', needs: '', pinned: true, createdAt: '2026-12-27T13:15:00',
      body: '① 로그인은 무조건 대표님께 직접 요청 (금고 비밀번호 대리 로그인 금지)\n② 새 뮤직비디오는 대표님 오류 점검·승인 뒤에만 업로드·발매\n③ Suno 좋아요(❤️)를 누르지 않은 곡은 먼저 물어본 뒤 진행\n④ 리치맨 포켓몬은 신태경 이사님 사전 컨펌 (데일리 뉴스는 요청 후 4시간 미회신 시 업로드)', comments: [] },
    { id: 'p2', kind: '공지', title: '독립 QC 본부 가동 — G-1~G-10 전부 PASS 전 업로드 금지', author: '김비서', status: '진행', channel: 'all', floor: '6F', needs: '', pinned: true, createdAt: '2026-12-27T13:20:00',
      body: '제작팀의 "다 됐어요"는 PASS가 아닙니다. 독립 QC 4파트(팩트·숫자·출처 / 비주얼·일관성 / 모바일 가독성·싱크·음향 / 권리·고지·하드 스톱)가 실제 산출물을 직접 열어 10대 하드 게이트를 전부 통과해야 보고·업로드 단계로 넘어갑니다. 하나라도 FAIL이면 즉시 제작팀 반려입니다.', comments: [] },
    { id: 'p3', kind: '검수', title: '가상 시청자 24인 블라인드 시사회 — 18/24 이상 추천 시 발행', author: '김비서', status: '진행', channel: 'all', floor: '6F', needs: '', createdAt: '2026-12-27T13:22:00',
      body: '6개 그룹 × 4명 = 24인 시뮬레이션(초등·10대 / 20대 MZ / 30대 실용파 / 40~50대 핵심층 / 60~70대 어르신 / 까다로운 비판가)으로 재미·유익·이탈 구간·혹평·개선안을 평가합니다.\n18명 이상 추천 = 발행 추천 / 14~17명 = 보완 후 발행 / 13명 이하 = 재구성. 항상 "가상 시청자 24인 시뮬레이션"임을 명시합니다.', comments: [] },
    { id: 'p4', kind: '공지', title: '6개 채널 전담팀 체계 완비 (2026-12-27)', author: '김비서', status: '완료', channel: 'all', floor: '10F', createdAt: '2026-12-27T13:05:00',
      body: '리치맨 포켓몬 · 같이가자 여행 · 러닝팝 · 새벽 레코드 · 오늘의 AI 브리핑 · 리치맨 컬렉터스 6개 채널 전부에 기획·취재/분석·제작·마케팅/홍보·독립 QA 전담팀 체계가 완비됐습니다.', comments: [] },
    { id: 'p5', kind: '할일', title: '러닝팝 ISSUE 18 본제작 v3 — 화요일 17:00 발행 목표', author: '김실장', status: '진행', channel: 'runningpop', floor: '2F', createdAt: '2026-12-27T13:10:00',
      body: 'ISSUE 18(20곡) 본제작 v3 진행 중. 노트북 Aside 매거진 제작 지시서 실행 · 화보 60장 · LOOK 14 교체 · 실제 판매 상품 디자인/색상/핏 일치 재구성 반영. 월요일 마감·검수를 거쳐 화요일 17:00 발행 목표입니다.',
      comments: [{ id: 'c1', author: '김비서', text: 'LOOK 14는 실제 판매 상품과 디자인·색상·핏이 똑같이 나오는지 QC에서 200% 확대 검수할게요.', at: '2026-12-27T13:40:00' }] },
    { id: 'p6', kind: '검수', title: '러닝팝 ISSUE 18 최종본 — 대표님 확인 후 발행', author: '김비서', status: '컨펌', channel: 'runningpop', floor: '2F', needs: '대표님', createdAt: '2026-12-27T14:05:00',
      body: 'ISSUE 18 최종본(20곡 · 약 01:14)이 나오면 독립 QC PASS를 확인한 뒤 대표님께 올립니다. 대표님 확인이 끝나야 예약·발행합니다.', comments: [] },
    { id: 'p7', kind: '할일', title: '같이가자 여행 Phase 1 — SEASON 0 입문 4종 제작 착수', author: '김실장', status: '진행', channel: 'gatigaja', floor: '5F', createdAt: '2026-12-27T12:41:00',
      body: 'Phase 0(3D 템플릿 v2 · 신규 카드 4종 · 로밍 공식 재확인) 완료 후 Phase 1 착수. 여권·항공권·Visit Japan Web·인천공항 통신사 로밍센터 입문 4종을 초등학생·어르신 눈높이로 제작합니다.', comments: [] },
    { id: 'p8', kind: '검수', title: '같이가자 여행 오사카 2호 3부작 — Blender 3D 지도 · 대표님 오류 점검 승인', author: '김비서', status: '컨펌', channel: 'gatigaja', floor: '5F', needs: '대표님', createdAt: '2026-12-27T12:55:00',
      body: '오사카 2호는 3박 4일 3부작으로 나눠 하루씩 공개 예정입니다. ROUTE MAP 텍스트-노란선 겹침 수정, Blender 5.3.1 + OSM 3D 지도 전면 교체, AI 재현 이미지 원칙(참고용 AI 재현 고지 · 한자(한글) 병기) 적용. 업로드 전 대표님 오류 점검·승인이 필요합니다.', comments: [] },
    { id: 'p9', kind: '검수', title: '리치맨 포켓몬 데일리 뉴스 5호 — 신태경 이사님 최종 컨펌 대기', author: '김실장', status: '컨펌', channel: 'pokemon', floor: '4F', needs: '이사님', createdAt: '2026-12-27T10:25:00',
      body: '데일리 뉴스 5호(A안, 본편 10분 03.6초 + PSA 앵글 쇼츠 41.7초). 이사님 초안 승인 완료, 완성 후 업로드·예약 전 최종 컨펌 자료 공유가 조건입니다.', comments: [] },
    { id: 'p10', kind: '공지', title: '리치맨 포켓몬 쇼츠 11편(A안 · 44.85초) — 이사님 최종 컨펌 완료', author: '김비서', status: '완료', channel: 'pokemon', floor: '4F', createdAt: '2026-12-27T12:02:00',
      body: '쇼츠 11편 A안이 최종 컨펌됐습니다. 期待値 → 기대값 수정·재렌더 조건 포함. 대회 규정 원문 재확인 · 슈링크 3종 · 다음 화 힌트가 들어갔습니다.', comments: [] },
    { id: 'p11', kind: '할일', title: '리치맨 컬렉터스 다음 편 기획 — 수·토 19:00 기본 편성', author: '김실장', status: '진행', channel: 'collectors', floor: '3F', createdAt: '2026-12-27T11:30:00',
      body: '수요일·토요일 19:00 본편, 21:00 쇼츠가 기본 편성입니다. 큰 이슈가 있을 때만 유연하게 추가합니다. 글로벌 경매·진품 검증·스토리·패키징 6역할 팀이 돌고 있습니다.', comments: [] },
    { id: 'p12', kind: '검수', title: '새벽 레코드 신곡 MV — 대표님 오류 점검 승인 대기', author: '꼼꼼이', status: '컨펌', channel: 'dawn', floor: '1F', needs: '대표님', source: 'muse_mail', createdAt: '2026-12-27T09:50:00',
      body: '서브폰 Meta Muse(꼼꼼이)가 만든 신곡 MV 최종본입니다. 새 MV는 대표님 오류 점검·승인 전에는 업로드·발매하지 않습니다.\n(예시 게시물 — @muse.ai 메일 자동 수집 흐름 시연)', comments: [] },
    { id: 'p13', kind: '공지', title: '오늘의 AI 브리핑 정기 편성 — 평일 08:00 본편 · 12:10 쇼츠', author: '김비서', status: '진행', channel: 'aibrief', floor: '1F', createdAt: '2026-12-27T09:00:00',
      body: '평일 매일 08:00 본편, 12:10 쇼츠. AI 취재/팩트체크 · 쉬운 해설 · 패키징 · 마케팅 · 독립 QA 팀이 매일 돌아갑니다.', comments: [] },
    { id: 'p14', kind: '공유', title: '매일 09:30 키워드 자동화 — 제목 앞단·설명 첫 2줄·태그·훅 즉시 적용', author: '김비서', status: '진행', channel: 'all', floor: '10F', createdAt: '2026-12-27T09:30:00',
      body: '6개 채널 관련 키워드를 매일 09:30 조회·분석해 업로드에 바로 반영합니다. 낚시·과장·본문과 어긋나는 숫자는 뺍니다.', comments: [] }
  ];

  const STATUS = { '대기': { c: '#8b97ad', next: '진행' }, '진행': { c: '#5aa2ff', next: '컨펌' }, '컨펌': { c: '#f0b44c', next: '완료' }, '완료': { c: '#3ecb96', next: '대기' } };
  const STATUSES = ['대기', '진행', '컨펌', '완료'];
  const KINDS = { '지시': '#e3b654', '할일': '#5aa2ff', '공지': '#9d82f7', '검수': '#f06661', '공유': '#3fc6b6' };
  const KIND_LIST = ['지시', '할일', '공지', '검수', '공유'];
  const AUTHORS = [
    { name: '대표님', c: '#e3b654', i: '대' }, { name: '김비서', c: '#5aa2ff', i: '비' }, { name: '김실장', c: '#9d82f7', i: '실' },
    { name: '꼼꼼이', c: '#e57ab0', i: '꼼' }, { name: 'Claude', c: '#e08a45', i: 'C' }, { name: 'ChatGPT', c: '#3ecb96', i: 'G' }, { name: 'Aside', c: '#8ba0c4', i: 'A' }
  ];
  const auInfo = (name) => AUTHORS.find((a) => a.name === name) || { name: name, c: '#8ba0c4', i: String(name || '?').slice(0, 1) };

  /* 회의방 — 작성자(참가자) · 멘션 칩 · 상태 태그 */
  const CHAT_ACTORS = [
    { name: '대표님', c: '#e3b654', i: '대' },
    { name: '김비서', c: '#5aa2ff', i: '비' },
    { name: '김실장', c: '#9d82f7', i: '실' },
    { name: '꼼꼼이', c: '#e57ab0', i: '꼼' },
    { name: '노트북 어사이드', c: '#3fc6b6', i: '노' },
    { name: '데스크탑 어사이드', c: '#8ba0c4', i: '데' },
    { name: '클로드', c: '#e08a45', i: '클' }
  ];
  const CHAT_MENTIONS = ['@전체', '@김비서', '@김실장', '@꼼꼼이', '@노트북 어사이드', '@데스크탑 어사이드', '@클로드'];
  const CHAT_STATUS = {
    '대기': { c: '#8b97ad', next: '전달됨' },
    '전달됨': { c: '#5aa2ff', next: '완료' },
    '완료': { c: '#3ecb96', next: '대기' }
  };
  const chatActorInfo = (name) => CHAT_ACTORS.find((a) => a.name === name) || { name: name, c: '#8ba0c4', i: String(name || '?').slice(0, 1) };

  const TABS = [
    { id: 'home', label: '홈 · 대표실 종합', bn: '홈', ic: '🏛️' },
    { id: 'floors', label: '10F 사옥 · 채널', bn: '사옥', ic: '🏢' },
    { id: 'board', label: '공유 게시판 · 지시', bn: '게시판', ic: '📋' },
    { id: 'chat', label: '회의방', bn: '회의방', ic: '🗣️' },
    { id: 'calendar', label: '발행 캘린더', bn: '캘린더', ic: '📅' },
    { id: 'qc', label: '독립 QC · 24인 시사회', bn: 'QC', ic: '🛡️' },
    { id: 'resources', label: '자료실 · 문서함', bn: '자료실', ic: '📁' },
    { id: 'team6', label: '팀6 일일분석', bn: '분석', ic: '📊' },
    { id: 'team7', label: '팀7 법무·컴플라이언스', bn: '법무', ic: '⚖️' },
    { id: 'team8', label: '팀8 댓글·커뮤니티', bn: '댓글', ic: '💬' }
  ];

  /* ───────────────────────── 2. 상태 · 저장 · Firebase 어댑터 ───────────────────────── */
  let state = { posts: [], events: [], customResources: [], chat: [], team6: null, team7: null, team8: null };
  let qcState = { gates: {}, scope: '', fixed: '', unk: '', will: 18, fun: 8.0, use: 8.0 };
  let ui = { tab: 'home', floorOpen: { '10F': true, '9F': true, '8F': true, cancer: true }, board: { status: '', author: '', channel: '', floor: '' }, chat: { actor: '대표님', draft: '' }, cal: { y: 2026, m: 11, sel: '' }, res: { cat: '' }, team6: { date: '' }, team7: {}, team8: {} };
  const fb = { ready: false, ref: null };
  let storeMode = 'local';

  function loadLocal() {
    let ok = false;
    try {
      const raw = localStorage.getItem(LSK.state);
      if (raw) {
        const d = JSON.parse(raw);
        if (d && Array.isArray(d.posts)) {
          state = { posts: d.posts, events: Array.isArray(d.events) ? d.events : [], customResources: Array.isArray(d.customResources) ? d.customResources : [], chat: Array.isArray(d.chat) ? d.chat : [], team6: null, team7: null, team8: null };
          ok = true;
        }
      }
    } catch (e) {}
    if (!ok) {
      state = { posts: clone(SEED_POSTS), events: [], customResources: [], chat: [], team6: null, team7: null, team8: null };
      saveLocal();
    }
  }
  function saveLocal() {
    try { localStorage.setItem(LSK.state, JSON.stringify(state)); } catch (e) {}
  }
  function loadQC() {
    try {
      const raw = localStorage.getItem(LSK.qc);
      if (raw) qcState = Object.assign(qcState, JSON.parse(raw));
    } catch (e) {}
  }
  function saveQC() {
    try { localStorage.setItem(LSK.qc, JSON.stringify(qcState)); } catch (e) {}
  }

  function objToList(v) { return v && typeof v === 'object' ? Object.values(v).filter(Boolean) : []; }
  function fbSet(path, val) { if (fb.ready && fb.ref) fb.ref.child(path).set(val).catch((e) => console.warn('fb set 실패', e)); }
  function fbRemove(path) { if (fb.ready && fb.ref) fb.ref.child(path).remove().catch((e) => console.warn('fb remove 실패', e)); }

  function loadScript(src) {
    return new Promise((res, rej) => {
      const s = document.createElement('script');
      s.src = src; s.onload = () => res(); s.onerror = () => rej(new Error('load fail ' + src));
      document.head.appendChild(s);
    });
  }

  /* ── Firebase Auth 모드 (2027-01-01 대표님 승인 보안 전환 준비) ─────────────
   *  CFG.auth.mode === 'google' → 익명 로그인(signInAnonymously)을 호출하지 않고
   *                               Google 로그인 + 허용 이메일(해시 비교)만 통과
   *  기본값 'anonymous'         → 기존과 100% 동일한 동작 (사이트 먹통 방지)
   *  콘솔(① Google 사용 설정 ② richman_company_v1 규칙 교체) 준비가 끝난 뒤
   *  config.js 의 auth.mode 만 'google' 로 바꿔 재배포하면 전환됩니다. */
  function fbAuthMode() { return (CFG.auth && CFG.auth.mode) || 'anonymous'; }
  function fbEmailAllowed(user) {
    const a = CFG.auth || {};
    const email = String((user && user.email) || '').trim().toLowerCase();
    if (!email) return false;
    if (a.allowedEmailSha256) return sha256(email) === String(a.allowedEmailSha256).trim().toLowerCase();
    if (Array.isArray(a.allowedEmails)) return a.allowedEmails.some((e) => String(e).trim().toLowerCase() === email);
    return false;
  }
  let fbGateMsg = '';

  async function ensureFirebaseSdk() {
    if (window.firebase && firebase.apps && firebase.apps.length) return;
    const V = 'https://www.gstatic.com/firebasejs/10.12.2/';
    await loadScript(V + 'firebase-app-compat.js');
    await loadScript(V + 'firebase-auth-compat.js');
    await loadScript(V + 'firebase-database-compat.js');
    if (!window.firebase) throw new Error('firebase sdk 없음');
    if (!firebase.apps.length) firebase.initializeApp(CFG.firebase);
  }

  async function fbGoogleSignIn() {
    try {
      if (!CFG.firebase || !CFG.firebase.databaseURL) { toast('Firebase 설정이 없습니다'); return; }
      await ensureFirebaseSdk();
      const provider = new firebase.auth.GoogleAuthProvider();
      provider.setCustomParameters({ prompt: 'select_account' });
      await firebase.auth().signInWithPopup(provider);
    } catch (e) {
      console.warn('Google 로그인 실패:', e && e.code);
      toast('Google 로그인 실패: ' + ((e && e.code) || '다시 시도해 주세요'));
    }
  }

  function fbAttach() {
    if (fb.ready) return;
    fb.ref = firebase.database().ref(CFG.dbRoot);
    fb.ready = true; storeMode = 'firebase';
    let firstPosts = true, firstEvents = true, firstRes = true;
    let lastPostsJson = JSON.stringify(state.posts), lastEventsJson = JSON.stringify(state.events), lastResJson = JSON.stringify(state.customResources);
    fb.ref.child('posts').on('value', (snap) => {
      const v = snap.val();
      if (v) {
        const list = objToList(v);
        const j = JSON.stringify(list);
        if (j !== lastPostsJson) { lastPostsJson = j; state.posts = list; saveLocal(); render(); }
      } else if (firstPosts && state.posts.length) {
        const obj = {}; state.posts.forEach((p) => { obj[p.id] = p; });
        fb.ref.child('posts').set(obj).catch((e) => console.warn(e));
      }
      firstPosts = false;
    });
    fb.ref.child('events').on('value', (snap) => {
      const v = snap.val();
      if (v) { const list = objToList(v); const j = JSON.stringify(list); if (j !== lastEventsJson) { lastEventsJson = j; state.events = list; saveLocal(); render(); } }
      else if (firstEvents && state.events.length) { const obj = {}; state.events.forEach((ev) => { obj[ev.id] = ev; }); fb.ref.child('events').set(obj).catch(() => {}); }
      firstEvents = false;
    });
    fb.ref.child('customResources').on('value', (snap) => {
      const v = snap.val();
      if (v) { const list = objToList(v); const j = JSON.stringify(list); if (j !== lastResJson) { lastResJson = j; state.customResources = list; saveLocal(); render(); } }
      else if (firstRes && state.customResources.length) { const obj = {}; state.customResources.forEach((r) => { obj[r.id] = r; }); fb.ref.child('customResources').set(obj).catch(() => {}); }
      firstRes = false;
    });
    /* 회의방 — chat/messages 실시간 읽기 (쓰기는 메시지 추가·상태·삭제 시 개별 반영) */
    let lastChatJson = JSON.stringify(state.chat);
    fb.ref.child('chat/messages').on('value', (snap) => {
      const list = objToList(snap.val()).slice().sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')) || String(a.id || '').localeCompare(String(b.id || '')));
      const j = JSON.stringify(list);
      if (j !== lastChatJson) { lastChatJson = j; state.chat = list; saveLocal(); if (ui.tab === 'chat') render(true); }
    });
    /* 팀6 · 전 채널 일일 분석팀 — 매일 09:10 KST 자동 분석 결과 (읽기 전용) */
    fb.ref.child('team6').on('value', (s) => { state.team6 = s.val() || null; render(); });
    /* 팀7 · 법무·컴플라이언스팀 — 업로드 전 6대 영역 체크리스트·에스컬레이션·AI 음악 매뉴얼 (읽기 전용) */
    fb.ref.child('team7').on('value', (s) => { state.team7 = s.val() || null; if (ui.tab === 'team7') render(true); });
    /* 팀8 · 댓글·커뮤니티 소통팀 — 일일 미답변 댓글 스캔·답변 초안·소재 (읽기 전용) */
    fb.ref.child('team8').on('value', (s) => { state.team8 = s.val() || null; if (ui.tab === 'team8') render(true); });
    fb.ref.child('meta').update({ updatedAt: Date.now(), version: CFG.version }).catch(() => {});
    updateModeBadge();
  }

  async function initFirebase() {
    if (!CFG.firebase || !CFG.firebase.databaseURL) return;
    try {
      await ensureFirebaseSdk();
      const auth = firebase.auth();
      if (fbAuthMode() === 'google') {
        /* Google 로그인 전용 — 익명 로그인 호출 없음. 허용 이메일만 실시간 연결 */
        auth.onAuthStateChanged((user) => {
          if (user && fbEmailAllowed(user)) { fbGateMsg = ''; fbAttach(); render(); return; }
          if (user) { fbGateMsg = '허용된 대표님 Google 계정이 아닙니다 — 자동 로그아웃했습니다.'; auth.signOut(); }
          else if (!fbGateMsg) { fbGateMsg = 'Google 로그인 후 실시간 공유가 연결됩니다.'; }
          fb.ready = false; storeMode = 'local'; updateModeBadge(); render();
        });
        return;
      }
      try { await auth.signInAnonymously(); } catch (e) { console.warn('익명 로그인 실패(규칙 확인):', e && e.code); }
      fbAttach();
    } catch (e) {
      console.warn('Firebase 연결 실패 — 로컬 모드 유지:', e);
      storeMode = 'local'; updateModeBadge();
    }
  }

  /* Google 로그인 전용 모드에서만 보이는 상단 안내 배지 (mode 'anonymous' 에서는 빈 문자열) */
  function authGateHtml() {
    if (fbAuthMode() !== 'google' || (storeMode === 'firebase' && fb.ready)) return '';
    return `<div class="auth-gate" style="--c:#5aa2ff"><div class="ag-txt"><b>🔐 실시간 공유 — 대표님 Google 로그인 필요</b><span>${esc(fbGateMsg || 'Google 로그인 후 실시간 공유가 연결됩니다. (익명 로그인 차단)')}</span></div><button class="btn sm primary" data-act="fb-google-signin">Google로 로그인</button></div>`;
  }

  function updateModeBadge() {
    const live = storeMode === 'firebase' && fb.ready;
    $$('.mode-badge').forEach((el) => { el.classList.toggle('live', live); el.innerHTML = '<i></i>' + (live ? '실시간 공유 연결됨' : '로컬 저장 모드'); });
  }

  /* ───────────────────────── 3. 테마 · 잠금 ───────────────────────── */
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    document.body.setAttribute('data-theme', t);
    try { localStorage.setItem(LSK.theme, t); } catch (e) {}
    $$('[data-act="theme"]').forEach((b) => { b.textContent = t === 'dark' ? '☀️' : '🌙'; });
  }
  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    applyTheme(cur);
  }

  /* '이 기기에서 계속 유지' — 비밀번호를 한 번 맞추면 localStorage 에 저장해 창·앱을 닫았다 열어도 유지.
   * 저장값은 현재 비밀번호 해시(데모 모드는 데모 비밀번호 토큰)와 비교하므로
   * config.js 의 passwordHash 가 바뀌면 자동으로 다시 잠깁니다. */
  function unlockToken() {
    if (CFG.passwordHash) return String(CFG.passwordHash).trim().toLowerCase();
    return CFG.demoPassword ? 'demo:' + CFG.demoPassword : '';
  }
  function isUnlocked() {
    try {
      const want = unlockToken();
      return !!want && localStorage.getItem(LSK.unlocked) === want;
    } catch (e) { return false; }
  }
  async function verifyPassword(input) {
    if (CFG.passwordHash) return sha256(input) === String(CFG.passwordHash).trim().toLowerCase();
    return !!CFG.demoPassword && input === String(CFG.demoPassword);
  }
  function showLock() {
    $('#lock').classList.remove('hidden');
    $('#app').classList.add('hidden');
    $('#lockInput').value = '';
    setTimeout(() => { try { $('#lockInput').focus(); } catch (e) {} }, 60);
  }
  function showApp() {
    $('#lock').classList.add('hidden');
    $('#app').classList.remove('hidden');
    render();
  }
  function setupLockHint() {
    const hint = $('#lockHint');
    if (!CFG.passwordHash) {
      hint.innerHTML = CFG.demoPassword
        ? `로컬 프로토타입 모드 · 데모 비밀번호 <b>${esc(CFG.demoPassword)}</b><br>배포 전에는 config.js 에서 실제 비밀번호를 직접 설정합니다.`
        : '비밀번호가 설정되지 않았습니다.';
    } else {
      hint.innerHTML = '전용 비밀번호로 열람하세요.';
    }
  }

  /* ───────────────────────── 4. 통합 검색 ───────────────────────── */
  function allResources() {
    return RESOURCES.concat(state.customResources.map((r) => Object.assign({ custom: true }, r)));
  }

  function runSearch(q) {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    const out = [];
    state.posts.forEach((p) => {
      const hay = [p.title, p.body, p.author, p.kind, p.status, chInfo(p.channel).name, p.needs, p.floor].join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '공유 게시판 · 지시', icon: '📝', title: p.title, sub: `${p.kind} · ${p.author} · ${p.status} · ${chInfo(p.channel).name}`, act: 'open-post', id: p.id });
    });
    CHANNELS.filter((c) => c.id !== 'all' && !c.planned).forEach((c) => {
      const hay = [c.name, c.short, c.handle, c.team, c.focus, c.cadence, c.floor].join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '채널 · 층', icon: '🏢', title: c.name, sub: `${c.floor} · ${c.handle} · ${c.cadence}`, act: 'go-channel', id: c.id });
    });
    {
      const hay = [PLANNED_ROOM.name, PLANNED_ROOM.role, PLANNED_ROOM.desc, PLANNED_ROOM.members.join(' '), PLANNED_ROOM.sources.join(' '), PLANNED_ROOM.medicalGates.map((g) => g.join(' ')).join(' '), '신규 기획실', '암 리포트', 'M-1', 'M-2', 'M-3'].join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '채널 · 층', icon: '🎗️', title: '신규 기획실 · ' + PLANNED_ROOM.name, sub: '개설 전 · 1차 공식 출처 100% 인용 · 의료 안전 게이트 M-1~M-3', act: 'go-floor', id: '', floor: 'cancer' });
    }
    BACKLOG_ROOMS.forEach((p) => {
      const extra = ['글로벌 바이크 매거진', '바이크', '오토바이', '바즐모', '바즐사', 'MotoGP', 'WSBK', '라이더', '신차'];
      const hay = [p.name, p.role, p.desc, p.concept.join(' '), p.safety.join(' '), (p.strength || []).join(' '), p.homeRole, '차기 후보', '백로그'].concat(extra).join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '채널 · 층', icon: p.mark, title: (p.id === 'bike' ? p.name : '차기 후보 · ' + p.name), sub: (p.id === 'bike' ? '신설 추진 · 겨울 런칭 · ' : '백로그 · ') + p.tagline, act: 'go-floor', id: '', floor: p.id });
    });
    FLOORS.forEach((f) => {
      const hay = [f.id, f.name, f.role, f.desc, f.slogan || '', f.members.join(' '), f.duties.join(' '), f.cadence].join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '채널 · 층', icon: '🏛️', title: `${f.id} ${f.name}`, sub: f.role, act: 'go-channel', id: f.channels[0] === 'all' ? 'all' : f.channels[0], floor: f.id });
    });
    allResources().forEach((r) => {
      const hay = [r.title, r.desc, resCat(r.cat).name, r.path, r.url].join(' ').toLowerCase();
      if (hay.includes(s)) out.push({ group: '자료실 · 문서함', icon: resCat(r.cat).icon, title: r.title, sub: `${resCat(r.cat).name} · ${r.desc || ''}`, act: 'goto-res', id: r.id, cat: r.cat });
    });
    GATES.forEach((g) => {
      if ([g.id, g.name, g.fail].join(' ').toLowerCase().includes(s)) out.push({ group: '독립 QC · 게이트', icon: '🛡️', title: `${g.id} ${g.name}`, sub: g.fail, act: 'goto-gate', id: g.id });
    });
    AUD_GROUPS.forEach((g) => {
      if ([g.name, g.types.join(' '), g.look].join(' ').toLowerCase().includes(s)) out.push({ group: '24인 시사회 패널', icon: g.icon, title: `${g.key}. ${g.name} (4명)`, sub: g.types.join(' · '), act: 'goto-gate', id: 'aud' });
    });
    // 일정 (오늘부터 21일)
    const now = new Date();
    for (let i = 0; i < 21 && out.length < 60; i++) {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() + i);
      const iso = isoDate(d);
      eventsForDate(iso).forEach((ev) => {
        if ([ev.title, ev.note, chInfo(ev.channel).name].join(' ').toLowerCase().includes(s)) {
          out.push({ group: '발행 캘린더', icon: '📅', title: ev.title, sub: `${iso} (${DOW_KO[d.getDay()]}) ${ev.time} · ${chInfo(ev.channel).name}`, act: 'goto-event', id: iso });
        }
      });
    }
    return out.slice(0, 40);
  }

  function renderSearchDropdown() {
    const q = $('#globalSearch').value;
    const box = $('#searchResults');
    if (!q.trim()) { box.classList.add('hidden'); box.innerHTML = ''; return; }
    const results = runSearch(q);
    if (!results.length) {
      box.innerHTML = `<div class="sr-empty">"${esc(q)}" 검색 결과가 없습니다.</div>`;
      box.classList.remove('hidden'); return;
    }
    const groups = [];
    const map = {};
    results.forEach((r) => { if (!map[r.group]) { map[r.group] = []; groups.push(r.group); } map[r.group].push(r); });
    box.innerHTML = groups.map((g) => `<div class="sr-group">${esc(g)}</div>` + map[g].slice(0, 6).map((r) =>
      `<button class="sr" data-act="${r.act}" data-id="${esc(r.id)}" ${r.cat ? `data-cat="${esc(r.cat)}"` : ''} ${r.floor ? `data-floor="${esc(r.floor)}"` : ''}>
         <span class="sr-ico">${r.icon}</span><span class="sr-txt"><b>${esc(r.title)}</b><small>${esc(r.sub)}</small></span>
       </button>`).join('')).join('');
    box.classList.remove('hidden');
  }
  function closeSearch() { $('#searchResults').classList.add('hidden'); }

  /* ───────────────────────── 5. 일정 계산 ───────────────────────── */
  function eventsForDate(iso) {
    const d = new Date(iso + 'T00:00:00');
    if (isNaN(d)) return [];
    const dow = d.getDay();
    const list = [];
    RECUR.forEach((r) => {
      if (r.days.includes(dow)) list.push({ key: r.id + '@' + iso, time: r.time, title: r.title, note: r.note, channel: r.channel, internal: !!r.internal, recurring: true });
    });
    ONEOFF.forEach((o) => { if (o.date === iso) list.push({ key: o.id, time: o.time, title: o.title, note: o.note, channel: o.channel, oneoff: true }); });
    state.events.forEach((e) => { if (e.date === iso) list.push({ key: e.id, id: e.id, time: e.time || '', title: e.title, note: e.note || '', channel: e.channel || 'all', custom: true }); });
    // 같은 날·시간·채널이면 단발(더 구체적인 제목) 우선, 반복 일정은 숨김
    return list.filter((ev) => ev.recurring ? !list.some((o) => !o.recurring && o.time === ev.time && o.channel === ev.channel) : true)
      .sort((a, b) => (a.time || '99:99').localeCompare(b.time || '99:99'));
  }

  function upcomingPublications(limit) {
    const now = new Date();
    const out = [];
    for (let i = 0; i < 21; i++) {
      const day = new Date(now.getFullYear(), now.getMonth(), now.getDate() + i);
      const iso = isoDate(day);
      eventsForDate(iso).forEach((ev) => {
        if (ev.internal) return;
        const parts = String(ev.time || '00:00').split(':');
        const dt = new Date(day.getFullYear(), day.getMonth(), day.getDate(), Number(parts[0]) || 0, Number(parts[1]) || 0);
        if (dt.getTime() >= now.getTime()) out.push(Object.assign({ dt: dt, iso: iso }, ev));
      });
    }
    out.sort((a, b) => a.dt - b.dt);
    return out.slice(0, limit || 5);
  }
  function fmtEventWhen(dt) {
    const now = new Date();
    const hm = pad2(dt.getHours()) + ':' + pad2(dt.getMinutes());
    if (isoDate(dt) === isoDate(now)) return '오늘 ' + hm;
    const t = new Date(now); t.setDate(now.getDate() + 1);
    if (isoDate(dt) === isoDate(t)) return '내일 ' + hm;
    return `${dt.getMonth() + 1}/${dt.getDate()} (${DOW_KO[dt.getDay()]}) ${hm}`;
  }

  /* ───────────────────────── 6. 공통 조각 ───────────────────────── */
  function chip(text, color) { return `<span class="chip" style="--c:${color}">${esc(text)}</span>`; }
  function statusChip(s) { const m = STATUS[s] || { c: '#8b97ad' }; return chip(s, m.c); }
  function kindChip(k) { return chip(k, KINDS[k] || '#8b97ad'); }
  function channelChip(ch, withName) { const c = chInfo(ch); return chip(withName ? c.name : c.short, c.accent); }
  function authorAvatar(name) { const a = auInfo(name); return `<i class="av" style="--c:${a.c}">${esc(a.i)}</i>${esc(name)}`; }
  function sortedPosts(list) {
    return list.slice().sort((a, b) => {
      const pa = a.pinned ? 1 : 0, pb = b.pinned ? 1 : 0;
      if (pa !== pb) return pb - pa;
      return new Date(b.createdAt || 0) - new Date(a.createdAt || 0);
    });
  }

  /* ───────────────────────── 7. 뷰: 홈 ───────────────────────── */
  function renderHome() {
    const posts = sortedPosts(state.posts);
    const active = posts.filter((p) => p.status === '진행').length;
    const confirm = posts.filter((p) => p.status === '컨펌').length;
    const todayIso = isoDate(new Date());
    const doneTotal = posts.filter((p) => p.status === '완료').length;
    const doneToday = posts.filter((p) => p.status === '완료' && p.createdAt && isoDate(new Date(p.createdAt)) === todayIso).length;
    const nextEv = upcomingPublications(1)[0];
    const need = posts.filter((p) => p.status === '컨펌' && p.needs);
    const now = new Date();
    const dateStr = `${now.getFullYear()}년 ${now.getMonth() + 1}월 ${now.getDate()}일 ${DOW_KO[now.getDay()]}요일`;
    const modeLabel = (storeMode === 'firebase' && fb.ready) ? '실시간 공유 연결됨' : '로컬 프로토타입 모드';

    const kpis = `
      <div class="kpi-grid">
        <button class="kpi" style="--c:#e3b654" data-act="tab" data-tab="floors">
          <div class="kpi-label">🏢 운영 채널</div><div class="kpi-val">6<small>개 채널</small></div>
          <div class="kpi-sub">10층 사옥 · 10개 층 가동 중 · 9F VIDEO LAB · 8F YUNGPOP MUSIC 신설 · 역사영화관 준비중</div>
        </button>
        <button class="kpi" style="--c:#5aa2ff" data-act="tab" data-tab="board" data-status="진행">
          <div class="kpi-label">🔵 진행 중</div><div class="kpi-val">${active}<small>건</small></div>
          <div class="kpi-sub">제작 · 검수 · 편성 작업</div>
        </button>
        <button class="kpi" style="--c:#f0b44c" data-act="tab" data-tab="board" data-status="컨펌">
          <div class="kpi-label">🟡 컨펌 대기</div><div class="kpi-val">${confirm}<small>건</small></div>
          <div class="kpi-sub">대표님 · 이사님 확인 대기</div>
        </button>
        <button class="kpi" style="--c:#3ecb96" data-act="tab" data-tab="board" data-status="완료">
          <div class="kpi-label">🟢 오늘 완료</div><div class="kpi-val">${doneToday}<small>건</small></div>
          <div class="kpi-sub">전체 완료 ${doneTotal}건</div>
        </button>
        <button class="kpi next" style="--c:#9d82f7" data-act="tab" data-tab="calendar">
          <div class="kpi-label">📅 다음 발행</div>
          <div class="kpi-val">${nextEv ? esc(fmtEventWhen(nextEv.dt)) : '—'}</div>
          <div class="kpi-sub">${nextEv ? esc(nextEv.title) : '예정된 발행 없음'}</div>
        </button>
      </div>`;

    const hero = `
      <section class="hero">
        <div class="hero-txt">
          <div class="hero-eyebrow">RICHMAN COMPANY · 10F HQ BOARD</div>
          <h1>리치맨 컴퍼니</h1>
          <p class="hero-sub">대표실 종합 — 6개 운영 채널 + 「역사영화관」 준비중 + 9F VIDEO LAB + 8F YUNGPOP MUSIC 레이블 · 10개 층이 한곳에서 돌아갑니다. 대표님은 여기서 모든 것을 봅니다.</p>
          <div class="hero-meta"><span>📅 ${esc(dateStr)}</span><span>🟢 ${esc(modeLabel)}</span><span>🛡️ QC G-1~G-10 · 24인 시사회</span></div>
        </div>
        <div class="tower" aria-label="층별 바로가기">
          ${FLOORS.map((f) => `<button class="tower-floor" data-act="go-floor" data-floor="${f.id}" style="--c:${f.accent}"><b>${f.id}</b><span>${esc(f.short)}</span></button>`).join('')}
        </div>
      </section>`;

    const needHtml = need.length ? `<div class="need-list">${need.map((p) => {
      const c = p.needs === '대표님' ? '#f0b44c' : '#9d82f7';
      return `<div class="need-card" style="--c:${c}" data-act="open-post" data-id="${p.id}">
        <div class="need-left">
          <span class="need-badge">${p.needs === '대표님' ? '👑 대표님 컨펌' : '📨 신태경 이사님 컨펌'}</span>
          <div class="need-title">${esc(p.title)}</div>
          <div class="need-meta">${channelChip(p.channel, true)} <span class="who">${authorAvatar(p.author)}</span> · ${fmtTime(p.createdAt)}</div>
        </div>
        <span class="need-go">열어 보기 →</span>
      </div>`;
    }).join('')}</div>` : `<div class="empty">✅ 지금 대표님 확인을 기다리는 항목이 없습니다.</div>`;

    const floorGrid = `<div class="floor-mini-grid">${FLOORS.map((f) => {
      const chs = f.channels.filter((id) => id !== 'all').map(chInfo);
      const ch = chs[0] || null;
      const cnt = state.posts.filter((p) => p.floor === f.id && p.status !== '완료').length;
      const conf = state.posts.filter((p) => p.floor === f.id && p.status === '컨펌').length;
      const roleText = f.id === '7F'
        ? '🎬 「역사영화관」 정식 편입(준비중) — “교과서 역사가 단편영화로 흐른다”'
        : f.id === '9F'
          ? '뮤직비디오·영상 전담팀 — 연출 · 편집 · AI 영상 · 제작 총기획'
        : f.id === '8F'
          ? '전문 음악 R&D · 음반 레이블 — LYRIC LAB · SOUND LAB · SUNO LAB · MASTERING LAB'
          : (chs.length > 1
            ? chs.map((c) => c.short + ' ' + c.handle).join(' · ') + ' — ' + f.cadence
            : (ch ? ch.handle + ' · ' + ch.cadence : f.role));
      // 홈에서 각 채널 유튜브로 원클릭 이동 (아코디언 안에 들어가지 않고 바로 열기)
      const ytLinks = chs.filter((c) => c.url).map((c) => `<a class="fm-yt" href="${esc(c.url)}" target="_blank" rel="noopener" title="${esc(c.name)} · ${esc(c.handle)}" aria-label="${esc(c.name)} 유튜브 채널 새 창으로 열기">▶ ${esc(c.short)} 유튜브 ↗</a>`).join('');
      return `<div class="floor-mini${ytLinks ? ' has-links' : ''}" style="--c:${f.accent}">
        <button class="fm-open" data-act="go-floor" data-floor="${f.id}" aria-label="${f.id} ${esc(f.short)} 층 열기">
          <div class="fm-top"><span class="fm-num">${f.id}</span><span class="fm-name">${f.mark} ${esc(f.short)}</span></div>
          <div class="fm-role">${esc(roleText)}</div>
          <div class="fm-foot"><span>진행 ${cnt}건${conf ? ` · <b>컨펌 ${conf}</b>` : ''}</span><span>열기 →</span></div>
        </button>
        ${ytLinks ? `<div class="fm-links">${ytLinks}</div>` : ''}
      </div>`;
    }).join('')}
      <div class="floor-mini" style="--c:${PLANNED_ROOM.accent}">
        <button class="fm-open" data-act="go-floor" data-floor="cancer" aria-label="신규 기획실 암 리포트 열기">
          <div class="fm-top"><span class="fm-num">NEW</span><span class="fm-name">${PLANNED_ROOM.mark} 암 리포트</span></div>
          <div class="fm-role">신규 기획실 · 개설 전 — 1차 공식 출처 100% 인용 · 의료 안전 게이트 M-1~M-3</div>
          <div class="fm-foot"><span>기존 6개 채널 안정화 후 가동</span><span>열기 →</span></div>
        </button>
      </div>
      ${BACKLOG_ROOMS.map((p) => `<div class="floor-mini backlog" style="--c:${p.accent}">
        <button class="fm-open" data-act="go-floor" data-floor="${p.id}" aria-label="${esc(p.name)} 열기">
          <div class="fm-top"><span class="fm-num">${esc(p.numLabel)}</span><span class="fm-name">${p.mark} ${esc(p.short)}</span></div>
          <div class="fm-role">${esc(p.homeRole)}</div>
          <div class="fm-foot"><span>${esc(p.homeFoot)}</span><span>열기 →</span></div>
        </button>
      </div>`).join('')}
    </div>`;

    const feed = `<div class="feed card" style="padding:4px 6px">${posts.slice(0, 7).map((p) => {
      const st = STATUS[p.status] || { c: '#8b97ad' };
      return `<div class="feed-item" data-act="open-post" data-id="${p.id}">
        <span class="feed-dot" style="--c:${st.c}"></span>
        <span class="feed-title">${esc(p.title)}</span>
        <span class="feed-meta">${esc(p.author)} · ${esc(p.status)} · ${fmtTime(p.createdAt)}</span>
      </div>`;
    }).join('')}</div>`;

    return `${hero}${kpis}
      <section class="sec">
        <div class="sec-head"><div><h2>⚡ 지금 대표님 확인 필요</h2><div class="sec-sub">컨펌 대기 ${need.length}건 — 확인하시면 다음 단계로 넘어갑니다</div></div>
          <button class="btn sm ghost" data-act="tab" data-tab="board" data-status="컨펌">게시판에서 전부 보기 →</button></div>
        ${needHtml}
      </section>
      <section class="sec">
        <div class="sec-head"><div><h2>🏢 층별 · 채널 한눈에</h2><div class="sec-sub">10F 대표실부터 1F Muse 허브까지 — 누르면 그 층이 열립니다</div></div>
          <button class="btn sm ghost" data-act="tab" data-tab="floors">10F 사옥 전체 보기 →</button></div>
        ${floorGrid}
      </section>
      <section class="sec">
        <div class="sec-head"><div><h2>🗞️ 최근 피드</h2><div class="sec-sub">가장 최근에 올라온 지시·할 일·검수</div></div>
          <button class="btn sm ghost" data-act="tab" data-tab="board">게시판 전체 →</button></div>
        ${feed}
      </section>`;
  }

  /* ───────────────────────── 8. 뷰: 10F 사옥 · 채널 ───────────────────────── */
  function channelCard(c) {
    return `<div class="ch-card" style="--c:${c.accent}">
      <div class="ch-top">
        <div><div class="ch-name">${esc(c.name)}</div><div class="ch-handle">${esc(c.handle)} · ${esc(c.floor)}</div></div>
        ${c.url ? `<a class="btn sm" href="${esc(c.url)}" target="_blank" rel="noopener">▶ 유튜브 열기 ↗</a>` : ''}
      </div>
      <div class="ch-rows">
        <div><span>전담팀</span><div>${esc(c.team)}</div></div>
        <div><span>핵심</span><div>${esc(c.focus)}</div></div>
        <div><span>편성</span><div>${esc(c.cadence)}</div></div>
        <div><span>상태</span><div>${esc(c.status)}</div></div>
        <div><span>담당 AI</span><div class="chip-row">${c.ai.map((a) => chip(a, c.accent)).join('')}</div></div>
      </div>
    </div>`;
  }

  function renderFloorCard(f) {
    const open = !!ui.floorOpen[f.id];
    const chs = f.channels.filter((id) => id !== 'all').map(chInfo);
    const posts = sortedPosts(state.posts.filter((p) => p.floor === f.id && p.status !== '완료')).slice(0, 4);
    const handles = chs.length ? chs.map((c) => c.handle).join(' · ') : '전사 공통';
    let extras = '';
    if (f.id === '6F') {
      extras = `<div class="kv" style="margin-top:10px">
        <div class="kv-k">10대 하드 게이트 (G-1 ~ G-10)</div>
        <div class="gate-mini">${GATES.map((g) => `<span title="${esc(g.name)}">${g.id}</span>`).join('')}</div>
        <div class="btn-row"><button class="btn sm primary" data-act="tab" data-tab="qc">🛡️ QC 체크리스트 · 24인 시사회 열기 →</button></div>
      </div>`;
    }
    if (f.id === '1F') {
      extras = `<div class="muse-card">
        <div class="muse-title">🤖 Muse(꼼꼼이) 허브</div>
        <p>서브폰 Meta Muse — <b>@muse.ai 메일 ↔ 리치맨 컴퍼니 보드 자동 수집</b>, DroidPod 직통, 각 채널 비주얼·영상 파트.
        외부 사이트 자동 접속이 제한되는 꼼꼼이는 기존 Gmail 감시를 거쳐 이 보드에 자동으로 올라옵니다.</p>
        <button class="btn sm" data-act="tab" data-tab="resources" data-rescat="tech">@muse.ai 연동 가이드 보기 →</button>
      </div>`;
    }
    if (f.id === '7F') {
      extras = `<div class="kv" style="margin-top:10px">
        <div class="kv-k">슬로건 · 핵심 포지셔닝</div>
        <div class="kv-v"><b>“${esc(f.slogan)}”</b><br>“시험 볼 때 장면이 그대로 떠오르는 단편영화형 교과 역사” — 고증·선행자료수집(하드 블록) → 10분 단편영화 + 3줄 기억 카드 → QC v2.2(역사 특화 10항목) → 24인 시사회</div>
      </div>
      <div class="btn-row"><button class="btn sm primary" data-act="goto-res" data-id="d10" data-cat="team">📘 역사영화관 전담팀 통합 전략지침 v1.0 보기 →</button></div>`;
    }
    if (f.id === '9F') {
      const vParts = [
        ['①', '🎥', '연출 · 스토리보드 / 시네마토그래피', '샷 사이즈 · 카메라 무빙 · 렌즈감 · 삼점/자연/네온 조명 · 10초 훅 · 감정 곡선 · 후렴 시각 폭발', '#ff8a6b'],
        ['②', '🤖', 'AI 영상 · 이미지 · VFX 워크플로우', '컷 간 캐릭터·의상·소품·배경 일관성 · 멀티소스(꼼꼼이·ChatGPT·Claude·Aside) · seek(t) 프레임 렌더 · AI 티 제거 5요소', '#5aa2ff'],
        ['③', '✂️', '편집 · 리듬/BPM 컷 · 색보정 · 모션타이포', 'BPM→프레임 컷 길이 공식 · J/L-cut·매치컷·스피드 램프 · 컬러 그레이딩 · 스마트폰 6인치 가독성 타이포', '#3ecb96'],
        ['④', '🛡️', '스마트폰 6인치 · 특집편 기준선 QC 연계', '특집편 G8gpYwQcU0I 품질 기준선 · 독립 검수팀 v2.2 22대 게이트 · 24인 시사회 통과 후 업로드', '#f0b44c']
      ];
      const vDocs = ['README.md', 'mv_directing_and_cinematography.md', 'editing_pacing_color.md', 'ai_video_pipeline.md', 'mv_planning_template.md', 'changelog.md'];
      extras = `<div class="ylab-flow" aria-label="VIDEO LAB 제작 총기획 흐름"><span>🎵 곡 완성</span><i>→</i><span>🎬 콘셉트·스토리보드</span><i>→</i><span>✂️ 편집·색보정</span><i>→</i><span>🛡️ QC v2.2</span><i>→</i><span>👑 대표님 승인</span></div>
      <div class="ylab-grid">
        ${vParts.map((p) => `<div class="ylab-card" style="--lc:${p[4]}">
          <div class="ylab-head"><b>${p[0]} ${p[1]} ${esc(p[2])}</b></div>
          <p>${esc(p[3])}</p>
        </div>`).join('')}
      </div>
      <div class="kv" style="margin-top:10px">
        <div class="kv-k">매일 쌓는 스킬 아카이브 — documents/video-lab/ (구축 중 · 메타 등록)</div>
        <div class="chip-row">${vDocs.map((x) => chip(x, f.accent)).join('')}</div>
        <div class="ylab-sub">매일 루프: 스킬 분석·비축 → 곡·기획 인계 → 콘셉트 1줄·금지 목록 → 스토리보드·컷 리스트 → 조명·색감·폰트·BPM 컷표 → 제작 → QC v2.2 → 24인 시사회</div>
      </div>
      <div class="stop-card" style="margin-top:10px"><b>하드 룰</b> · 새 뮤직비디오는 대표님 오류 점검·승인 뒤 업로드 · Suno 좋아요(❤️) 미체크 곡 제작 금지 · 타인 영상·이미지 무단 복제 금지 · 실물·AI 재현 고지 · 스마트폰 6인치 화면 기준</div>
      <div class="btn-row"><button class="btn sm primary" data-act="goto-res" data-id="d17" data-cat="team">🎬 VIDEO LAB 카드 →</button></div>`;
    }
    if (f.id === '8F') {
      const yGenres = [
        ['①', '💃', '댄스 · 유로댄스', '2000년대 댄스 · 나이트 · 후크송 (러닝팝 주력)'],
        ['②', '🎸', '업템포 락밴드', '질주 · 페스티벌 · 라이브 에너지'],
        ['③', '🌃', '신스팝 · 시티팝', '야간 드라이브 · 도시적 감각'],
        ['④', '🎹', '발라드 · R&B 락발라드', '소등연기 · 서한 주력'],
        ['⑤', '🎤', '힙합 · 랩', '진짜 라임 · 플로우 (어정쩡한 랩 금지)'],
        ['⑥', '🪕', '인디 · 어쿠스틱', '담백한 구어 · 일상 · 산책']
      ];
      extras = `<div class="ylab-flow" aria-label="4대 R&D 파이프라인"><span>✍️ LYRIC LAB</span><i>→</i><span>🎹 SOUND LAB</span><i>→</i><span>🎛️ SUNO LAB</span><i>→</i><span>🎚️ MASTERING LAB</span><i>→</i><span>🎧 대표님 최종 청취 승인</span></div>
      <div class="ylab-grid">
        <div class="ylab-card" style="--lc:#ff5fa2">
          <div class="ylab-head"><b>✍️ 작사가 분석팀</b><span>LYRIC LAB</span></div>
          <p>국내·해외 히트 작사가의 문법을 분석해 <b>AI 티를 영구 퇴출</b>하는 작사 스킬. 국내 8인·해외 6인 작사가 카드 · AI 금지어·치환 사전 · 차트 실측 문법 · 12항목 하드 검수.</p>
          <div class="ylab-sub">문서: documents/lyric-lab/ · 한국_히트작사가_AI티제거_작사스킬.md</div>
        </div>
        <div class="ylab-card" style="--lc:#5aa2ff">
          <div class="ylab-head"><b>🎹 작곡가·프로듀서 분석팀</b><span>SOUND LAB</span></div>
          <p>국내·해외 히트 작곡가·프로듀서의 <b>코드 진행 · 편곡 · 드랍 · 보컬 디렉팅</b>을 분석. 장르별 코드·편곡 블루프린트와 <b>가사 → Suno Style Prompt 변환</b>까지.</p>
          <div class="ylab-sub">문서: documents/sound-lab/ · lyric_to_suno_style_mapping.md</div>
        </div>
        <div class="ylab-card" style="--lc:#f0b44c">
          <div class="ylab-head"><b>🎛️ Suno 전담 분석·연구팀</b><span>SUNO LAB</span></div>
          <p>Suno 공식 문서·업데이트·<b>메타태그 문법</b>과 전 기능(<b>Custom · Extend · Cover · Personas · Remaster · Stems · Exclude</b>)을 상시 연구·검증. Style/Exclude Prompt 공식과 <b>증상별 오류 처방표</b>로 의도대로 100% 뽑아낸다.</p>
          <div class="ylab-sub">문서: documents/suno-lab/ · metatags_and_formatting.md · troubleshooting_matrix.md</div>
        </div>
        <div class="ylab-card" style="--lc:#b48cff">
          <div class="ylab-head"><b>🎚️ 전문 마스터링·사운드 엔지니어링팀</b><span>MASTERING LAB</span></div>
          <p>플랫폼별 공식 라우드니스 규격(YouTube·Spotify·Apple Music·국내 유통)과 <b>AI 음원 특화 클린업·마스터링 체인</b>(하이패스·머드 컷·디에서·글루 컴프·트루 피크 -1.0 dBTP), <b>FFmpeg 자동화 레시피</b>, 20곡 컴필레이션 최종 QC.</p>
          <div class="ylab-sub">문서: documents/mastering-lab/ · platform_loudness_specs.md · compilation_qc_checklist.md</div>
        </div>
        <div class="ylab-card ylab-wide" style="--lc:#3ecb96">
          <div class="ylab-head"><b>🗄️ 일일 곡·가사 R&D 아카이브</b><span>DAILY ARCHIVE</span></div>
          <p>매일 스킬 분석 + 좋은 가사·곡 시안을 만들어 <b>버전 관리하며 영구 저장</b>. 매일 루프: 스킬 분석 → 원곡 분석 시트 → 가사·곡 시안 → 12항목 검수 → 아카이브 저장. 곡이 필요하면 그날 바로 전문가 수준으로.</p>
          <div class="ylab-sub">문서: lyric-lab/changelog.md · sound-lab/ · suno-lab/ · mastering-lab/ (버전업 기록)</div>
        </div>
      </div>
      <div class="kv" style="margin-top:10px">
        <div class="kv-k">장르별 6개 독립 스킬 트랙 — 작사(LYRIC LAB) · 사운드(SOUND LAB) 한 쌍 + SUNO LAB 공통 실행 스킬</div>
        <div class="ylab-genres">${yGenres.map((g) => `<div class="ylab-genre"><span class="yn">${g[0]}</span><div><b class="yt">${g[1]} ${esc(g[2])}</b><span class="yd">${esc(g[3])}</span></div></div>`).join('')}</div>
      </div>
      <div class="stop-card" style="margin-top:10px"><b>하드 룰</b> · Suno 좋아요(❤️)를 대표님이 누르지 않은 곡은 임의로 제작·발매하지 않고 먼저 묻기 · 새 뮤직비디오는 대표님 오류 점검·승인 뒤 업로드 · 실존 아티스트·곡명·커버·리메이크 금지 · 매일 결과는 아카이브에 저장</div>
      <div class="btn-row">
        <button class="btn sm primary" data-act="goto-res" data-id="d12" data-cat="team">✍️ LYRIC LAB 카드 →</button>
        <button class="btn sm primary" data-act="goto-res" data-id="d13" data-cat="team">🎹 SOUND LAB 카드 →</button>
        <button class="btn sm primary" data-act="goto-res" data-id="d15" data-cat="team">🎛️ SUNO LAB 카드 →</button>
        <button class="btn sm primary" data-act="goto-res" data-id="d16" data-cat="team">🎚️ MASTERING LAB 카드 →</button>
        <button class="btn sm" data-act="goto-res" data-id="d14" data-cat="team">📘 한국 히트 작사가 작사 스킬 v1.0 카드 →</button>
      </div>`;
    }
    return `<section class="floor card" id="floor-${f.id}" style="--c:${f.accent}">
      <button class="floor-head" data-act="floor" data-floor="${f.id}">
        <div class="floor-num">${f.id}</div>
        <div class="floor-main">
          <div class="floor-name">${f.mark} ${esc(f.name)}${f.badge ? ` <span class="chip" style="--c:${f.accent}">${esc(f.badge)}</span>` : ''}</div>
          <div class="floor-role">${esc(f.role)}</div>
          <div class="floor-tags">${f.members.map((m) => `<span class="mini-tag">${esc(m)}</span>`).join('')}</div>
        </div>
        <div class="floor-side"><span>${esc(handles)}</span><span class="chev">${open ? '▲' : '▼'}</span></div>
      </button>
      ${open ? `<div class="floor-body">
        <p class="floor-desc">${esc(f.desc)}</p>
        <div class="kv-grid">
          <div class="kv"><div class="kv-k">담당 AI</div><div class="kv-v chip-row">${f.ai.map((a) => chip(a, f.accent)).join('')}</div></div>
          <div class="kv"><div class="kv-k">발행 주기</div><div class="kv-v">${esc(f.cadence)}</div></div>
          <div class="kv" style="grid-column:1/-1"><div class="kv-k">핵심 역할</div><div class="kv-v"><ul>${f.duties.map((d) => `<li>${esc(d)}</li>`).join('')}</ul></div></div>
        </div>
        ${chs.map(channelCard).join('')}
        ${extras}
        <div class="floor-posts">
          <h4>🔄 이 층 진행 작업 ${posts.length ? '' : '— 없음'}</h4>
          ${posts.map((p) => `<div class="fp-item" data-act="open-post" data-id="${p.id}">${statusChip(p.status)}<span class="ft">${esc(p.title)}</span><span class="dim" style="font-size:11.5px">${esc(p.author)}</span></div>`).join('')}
          <div class="btn-row"><button class="btn sm" data-act="board-floor" data-floor="${f.id}">이 층 게시물 전부 보기 →</button></div>
        </div>
      </div>` : ''}
    </section>`;
  }

  function renderPlannedCard() {
    const p = PLANNED_ROOM;
    const open = !!ui.floorOpen.cancer;
    return `<section class="floor card planned" id="floor-cancer" style="--c:${p.accent}">
      <button class="floor-head" data-act="floor" data-floor="cancer">
        <div class="floor-num">NEW</div>
        <div class="floor-main">
          <div class="floor-name">${p.mark} 신규 기획실 · ${esc(p.name)} <span class="chip" style="--c:${p.accent}">개설 전</span></div>
          <div class="floor-role">${esc(p.role)}</div>
          <div class="floor-tags"><span class="mini-tag">1차 공식 출처 100% 인용</span><span class="mini-tag">의료 안전 게이트 M-1~M-3</span><span class="mini-tag">기존 6개 채널 안정화 후 가동</span></div>
        </div>
        <div class="floor-side"><span>개설 전</span><span class="chev">${open ? '▲' : '▼'}</span></div>
      </button>
      ${open ? `<div class="floor-body">
        <p class="floor-desc">${esc(p.desc)}</p>
        <div class="kv-grid">
          <div class="kv"><div class="kv-k">1차 공식 출처 — 100% 인용 (카더라·블로그·유튜브 재인용 금지)</div><div class="kv-v chip-row">${p.sources.map((s) => `<span class="chip" style="--c:${p.accent}">${esc(s)}</span>`).join('')}</div></div>
          <div class="kv"><div class="kv-k">발행 주기 (본 가동 시)</div><div class="kv-v">${esc(p.cadence)}</div></div>
        </div>
        <div class="med-box">
          <div class="kv-k">의료 안전 게이트 M-1 ~ M-3 (6F 독립 QC 연동 · 예외 0건)</div>
          ${p.medicalGates.map((g) => `<div class="med-gate"><span class="mgid">${g[0]}</span><div class="med-txt"><b>${esc(g[1])}</b><span>${esc(g[2] || '')}</span></div></div>`).join('')}
        </div>
        <div class="kv-grid" style="margin-top:10px">
          <div class="kv"><div class="kv-k">전담팀 6개 파트</div><div class="kv-v"><ul>${p.members.map((m) => `<li>${esc(m)}</li>`).join('')}</ul></div></div>
          <div class="kv"><div class="kv-k">개설 로드맵</div><div class="kv-v"><ul>${p.phases.map((ph) => `<li><b>${esc(ph[0])}</b> — ${esc(ph[1])}</li>`).join('')}</ul></div></div>
        </div>
        <div class="kv" style="margin-top:10px"><div class="kv-k">핵심 준법 원칙</div><div class="kv-v"><ul>${p.duties.map((d) => `<li>${esc(d)}</li>`).join('')}</ul></div></div>
        <div class="stop-card" style="margin-top:10px"><b>표준 의료 면책 고지 (오프닝 3초 + 하단 고정 + 설명란 최상단)</b><br>“${esc(p.disclaimer)}”</div>
        <div class="btn-row"><button class="btn sm primary" data-act="goto-res" data-id="d9" data-cat="team">📘 전담팀 통합 전략지침 v1.0 보기 →</button></div>
      </div>` : ''}
    </section>`;
  }

  function renderBacklogCard(p) {
    const open = !!ui.floorOpen[p.id];
    return `<section class="floor card planned backlog" id="floor-${p.id}" style="--c:${p.accent}">
      <button class="floor-head" data-act="floor" data-floor="${p.id}">
        <div class="floor-num">${esc(p.numLabel)}</div>
        <div class="floor-main">
          <div class="floor-name">${p.mark} ${esc(p.name)} <span class="chip" style="--c:${p.accent}">${esc(p.badge)}</span></div>
          <div class="floor-role">${esc(p.role)}</div>
          <div class="floor-tags">${p.tags.map((t) => `<span class="mini-tag">${esc(t)}</span>`).join('')}</div>
        </div>
        <div class="floor-side"><span>${esc(p.sideLabel)}</span><span class="chev">${open ? '▲' : '▼'}</span></div>
      </button>
      ${open ? `<div class="floor-body">
        <p class="floor-desc">${esc(p.desc)}</p>
        <div class="kv-grid">
          <div class="kv"><div class="kv-k">컨셉</div><div class="kv-v"><ul>${p.concept.map((c) => `<li>${esc(c)}</li>`).join('')}</ul></div></div>
          <div class="kv"><div class="kv-k">상태 · 착수 시점</div><div class="kv-v"><b>${esc(p.status)}</b><br>${esc(p.timing)}</div></div>
        </div>
        ${(p.strength && p.strength.length) ? `<div class="kv" style="margin-top:10px"><div class="kv-k">강점 · 초기 시드</div><div class="kv-v"><ul>${p.strength.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div></div>` : ''}
        <div class="stop-card" style="margin-top:10px"><b>안전선 · 팩트체크 원칙</b>${p.safety.map((x) => `<div>· ${esc(x)}</div>`).join('')}</div>
      </div>` : ''}
    </section>`;
  }

  function renderFloors() {
    return `
      <div class="page-head">
        <div><h1>🏢 10F 사옥 · 채널</h1><p>10층부터 1층까지 — 층을 누르면 역할 · 담당 AI · 진행 작업 · 발행 주기 · 유튜브 링크가 펼쳐집니다. 맨 아래에는 <b>신규 기획실</b>과 <b>차기 후보(백로그)</b>가 있습니다.</p></div>
      </div>
      <div class="floor-list">${FLOORS.map(renderFloorCard).join('')}${renderPlannedCard()}${BACKLOG_ROOMS.map(renderBacklogCard).join('')}</div>
      <section class="sec">
        <div class="sec-head"><div><h2>📜 전 채널 공통 절대 원칙</h2><div class="sec-sub">6개 채널 전부에 적용되는 기준</div></div></div>
        <div class="principle-grid">
          ${PRINCIPLES.map((p, i) => `<div class="principle"><span class="pn">${i + 1}</span><div><b>${esc(p[0])}</b> — ${esc(p[1])}</div></div>`).join('')}
        </div>
      </section>
      <section class="sec">
        <div class="sec-head"><div><h2>🛑 하드 스톱 4종</h2><div class="sec-sub">이 4가지만은 반드시 대표님·이사님 확인 후 진행</div></div>
          <button class="btn sm ghost" data-act="tab" data-tab="qc">QC 체크리스트 →</button></div>
        <div class="stop-card">
          ${HARD_STOPS.map((h) => `<div><b>${h[0]}. ${esc(h[1])}</b> — ${esc(h[2])}</div>`).join('')}
        </div>
      </section>`;
  }

  /* ───────────────────────── 9. 뷰: 공유 게시판 ───────────────────────── */
  function postCard(p) {
    const ch = chInfo(p.channel), st = STATUS[p.status] || { c: '#8b97ad' }, kd = KINDS[p.kind] || '#8b97ad';
    const next = st.next || '진행';
    const nextJosa = roJosa(next);
    return `<article class="post card ${p.pinned ? 'pinned' : ''}" style="--st:${st.c}">
      <div class="post-top">
        ${p.pinned ? '<span class="pin" title="상단 고정">📌</span>' : ''}
        ${chip(p.kind, kd)} ${chip(p.status, st.c)} ${chip(p.floor + ' ' + ch.short, ch.accent)}
        ${p.needs ? chip(p.needs === '대표님' ? '대표님 컨펌' : '이사님 컨펌', p.needs === '대표님' ? '#f0b44c' : '#9d82f7') : ''}
        ${p.source === 'muse_mail' ? chip('📧 @muse.ai 수집', '#e57ab0') : ''}
        <span class="spacer"></span><span class="post-time">${fmtTime(p.createdAt)}</span>
      </div>
      <h3 class="post-title" data-act="open-post" data-id="${p.id}">${esc(p.title)}</h3>
      <p class="post-body">${esc(p.body)}</p>
      <div class="post-foot">
        <span class="who">${authorAvatar(p.author)}${(p.comments && p.comments.length) ? ` · 💬 ${p.comments.length}` : ''}</span>
        <span class="post-btns">
          <button class="btn sm ghost" data-act="advance" data-id="${p.id}" title="상태를 다음 단계로">${esc(next)}${nextJosa} →</button>
          <button class="btn sm" data-act="open-post" data-id="${p.id}">열기</button>
        </span>
      </div>
    </article>`;
  }

  function renderBoard() {
    const f = ui.board;
    const base = state.posts.filter((p) => (!f.author || p.author === f.author) && (!f.channel || p.channel === f.channel) && (!f.floor || p.floor === f.floor));
    const counts = { all: base.length };
    STATUSES.forEach((s) => { counts[s] = base.filter((p) => p.status === s).length; });
    let list = sortedPosts(f.status ? base.filter((p) => p.status === f.status) : base);

    const segHtml = [`<button class="seg ${!f.status ? 'on' : ''}" data-act="f-status" data-v="">전체 <b>${counts.all}</b></button>`]
      .concat(STATUSES.map((s) => `<button class="seg ${f.status === s ? 'on' : ''}" data-act="f-status" data-v="${s}"><span style="color:${STATUS[s].c}">●</span> ${s} <b>${counts[s]}</b></button>`)).join('');

    const authorHtml = [`<button class="seg ${!f.author ? 'on' : ''}" data-act="f-author" data-v="">전체</button>`]
      .concat(AUTHORS.map((a) => `<button class="seg ${f.author === a.name ? 'on' : ''}" data-act="f-author" data-v="${esc(a.name)}">${esc(a.name)}</button>`)).join('');

    const chOpts = [`<option value="">전체 채널</option>`]
      .concat(CHANNELS.map((c) => `<option value="${c.id}" ${f.channel === c.id ? 'selected' : ''}>${esc(c.floor)} · ${esc(c.name)}</option>`)).join('');

    return `
      <div class="page-head">
        <div><h1>📋 공유 게시판 · 지시</h1><p>지시·할 일·검수·공지를 한곳에. 상태는 <b>대기 → 진행 → 컨펌 → 완료</b>로 흐릅니다.</p></div>
        <div class="page-actions">
          <button class="btn primary" data-act="new-post">＋ 새 지시 · 글 등록</button>
        </div>
      </div>
      <div class="seg-row">${segHtml}</div>
      <div class="filter-bar">
        <div class="filter-line"><label>작성자</label><div class="seg-row">${authorHtml}</div></div>
        <div class="filter-line"><label>채널</label>
          <select class="select" id="boardChannel" aria-label="채널 필터">${chOpts}</select>
          ${f.floor ? `<span class="chip" style="--c:#e3b654">🏢 ${esc(f.floor)} 게시물만</span>` : ''}
          ${(f.status || f.author || f.channel || f.floor) ? `<button class="btn sm ghost" data-act="f-clear">필터 초기화</button>` : ''}
          <span class="dim" style="font-size:12px;margin-left:auto">${list.length}건 표시</span>
        </div>
      </div>
      <div class="post-list">
        ${list.length ? list.map(postCard).join('') : `<div class="empty">조건에 맞는 게시물이 없습니다.<br>필터를 바꾸거나 <b>＋ 새 지시 · 글 등록</b>으로 올려 보세요.</div>`}
      </div>`;
  }

  /* ───────────────────────── 10. 뷰: 발행 캘린더 ───────────────────────── */
  function renderCalendar() {
    const { y, m, sel } = ui.cal;
    const first = new Date(y, m, 1);
    const startDow = first.getDay();
    const daysInMonth = new Date(y, m + 1, 0).getDate();
    const cells = Math.ceil((startDow + daysInMonth) / 7) * 7;
    const todayIso = isoDate(new Date());

    let grid = ['일', '월', '화', '수', '목', '금', '토'].map((d, i) => `<div class="cal-dow ${i === 0 ? 'sun' : i === 6 ? 'sat' : ''}">${d}</div>`).join('');
    for (let i = 0; i < cells; i++) {
      const dayNum = i - startDow + 1;
      const d = new Date(y, m, dayNum);
      const iso = isoDate(d);
      const other = dayNum < 1 || dayNum > daysInMonth;
      const evs = eventsForDate(iso);
      const shown = evs.slice(0, 3);
      grid += `<button class="cal-cell ${other ? 'other' : ''} ${iso === todayIso ? 'today' : ''} ${iso === sel ? 'sel' : ''}" data-act="cal-day" data-date="${iso}">
        <span class="dnum">${d.getDate()}${iso === todayIso ? '<small>오늘</small>' : ''}</span>
        ${shown.map((ev) => { const c = chInfo(ev.channel).accent; return `<span class="ev ${ev.internal ? 'internal' : ''}" style="--c:${c}" title="${esc(ev.time + ' ' + ev.title)}"><span class="ev-t">${esc(ev.time)}</span><span class="ev-txt">${esc(ev.title)}</span></span>`; }).join('')}
        ${evs.length > 3 ? `<span class="more-ev">+${evs.length - 3}개</span>` : ''}
      </button>`;
    }

    const selDate = new Date(sel + 'T00:00:00');
    const selEvs = eventsForDate(sel);
    const dayPanel = `
      <aside class="day-panel card">
        <div class="day-title">${isNaN(selDate) ? '날짜 선택' : `${selDate.getMonth() + 1}월 ${selDate.getDate()}일 (${DOW_KO[selDate.getDay()]})`}</div>
        <div class="day-sub">${selEvs.length}개 일정${sel === todayIso ? ' · 오늘' : ''}</div>
        <div class="day-list">
          ${selEvs.length ? selEvs.map((ev) => { const c = chInfo(ev.channel); return `<div class="day-ev" style="--c:${c.accent}">
            <div class="day-ev-top">⏰ ${esc(ev.time)} · ${esc(c.short)}${ev.internal ? ' · 내부 루틴' : ''}</div>
            <div class="day-ev-t">${esc(ev.title)}</div>
            ${ev.note ? `<div class="day-ev-n">${esc(ev.note)}</div>` : ''}
            ${ev.custom ? `<button class="btn sm danger" data-act="del-event" data-id="${ev.id}">삭제</button>` : ''}
          </div>`; }).join('') : `<div class="empty" style="padding:18px 10px">이 날은 일정이 없습니다.<br>+ 일정 추가로 등록해 보세요.</div>`}
        </div>
        <div class="btn-row"><button class="btn sm primary" data-act="new-event">＋ 일정 추가</button></div>
      </aside>`;

    return `
      <div class="page-head">
        <div><h1>📅 발행 캘린더</h1><p>정기 편성은 매월 자동으로 반복됩니다. 단발 일정은 <b>＋ 일정 추가</b>로 등록하세요.</p></div>
        <div class="page-actions"><button class="btn primary" data-act="new-event">＋ 일정 추가</button></div>
      </div>
      <div class="cal-wrap">
        <section class="cal-card card">
          <div class="cal-head">
            <div class="cal-title">${y}년 ${m + 1}월</div>
            <div class="cal-nav">
              <button class="icon-btn sm" data-act="cal-prev" aria-label="이전 달">‹</button>
              <button class="btn sm" data-act="cal-today">오늘</button>
              <button class="icon-btn sm" data-act="cal-next" aria-label="다음 달">›</button>
            </div>
          </div>
          <div class="cal-grid">${grid}</div>
        </section>
        ${dayPanel}
      </div>
      <section class="sec">
        <div class="sec-head"><div><h2>🗓️ 정기 편성표</h2><div class="sec-sub">6개 채널의 고정 편성과 공통 루틴</div></div></div>
        <div class="cadence-grid">
          ${CADENCE.map((c) => { const ch = chInfo(c.channel); return `<div class="cad-card" style="--c:${ch.accent}">
            <div class="cad-name"><span style="color:${ch.accent}">●</span> ${esc(c.title)}</div>
            ${c.lines.map((l) => `<div class="cad-line">${l}</div>`).join('')}
            ${ch.url ? `<div class="btn-row"><a class="btn sm ghost" href="${esc(ch.url)}" target="_blank" rel="noopener">${esc(ch.handle)} ↗</a></div>` : ''}
          </div>`; }).join('')}
        </div>
      </section>`;
  }

  /* ───────────────────────── 11. 뷰: 독립 QC · 24인 시사회 ───────────────────────── */
  function qcCounts() {
    const vals = GATES.map((g) => qcState.gates[g.id]);
    return { pass: vals.filter((v) => v === 'pass').length, fail: vals.filter((v) => v === 'fail').length, total: GATES.length };
  }
  function qcResult() {
    const c = qcCounts();
    if (c.fail > 0) return { key: 'FAIL', color: '#f06661', ico: '⛔', title: 'FAIL — 제작팀 반려', sub: 'FAIL 게이트를 수정한 뒤 다시 검수합니다. 우회·예외 금지.' };
    if (c.pass === c.total) return { key: 'PASS', color: '#3ecb96', ico: '✅', title: 'PASS — 업로드 단계로 진행 가능', sub: '10대 하드 게이트 전부 PASS. 다음은 24인 시사회(18/24 이상 추천)입니다.' };
    return { key: '검수 중', color: '#f0b44c', ico: '🕵️', title: '검수 전 / 검수 중', sub: `PASS ${c.pass} / ${c.total} — 모든 게이트를 직접 확인해 PASS 또는 FAIL로 표시하세요.` };
  }
  function stampText() {
    const r = qcResult();
    const scope = qcState.scope || '(영상 길이 · 프레임/콘택트시트 직접 확인 · TTS/자막 · 출처 건수)';
    const fixed = qcState.fixed || '(0건 또는 수정 내역 명시)';
    const unk = qcState.unk || '(없음 또는 확인 전 상태 솔직 기재 — 절대 추정 금지)';
    return `[독립 QC 결과] ${r.key} (반려 사유·수정 횟수)\n- 검사 범위: ${scope}\n- 발견·수정한 오류: ${fixed}\n- 미확인 항목: ${unk}`;
  }
  function audVerdict(w) {
    if (w >= 18) return { t: '발행 추천', c: '#3ecb96', e: '🟢', sub: '18명 이상 — 발행 단계로 진행' };
    if (w >= 14) return { t: '보완 후 발행', c: '#f0b44c', e: '🟡', sub: '14~17명 — 아쉬운 점을 고친 뒤 발행' };
    return { t: '재구성', c: '#f06661', e: '🔴', sub: '13명 이하 — 기획·구성을 다시 잡기' };
  }
  function audText() {
    const v = audVerdict(Number(qcState.will) || 0);
    return `[가상 시청자 분석팀 · 24인 시뮬레이션 결과]\n- 계속 볼 의향: ${Number(qcState.will) || 0} / 24명  |  재미: ${Number(qcState.fun).toFixed(1)} / 10  |  유익: ${Number(qcState.use).toFixed(1)} / 10\n- 판정: ${v.t}\n- 이탈 위험 구간 TOP 3: (MM:SS · 이유)\n- 가장 아쉬운 점 TOP 3:\n- 고치면 대박날 포인트 TOP 3:\n- 한줄 총평 (대표 3명): [초딩] / [60대 어르신] / [까다로운 비판자]`;
  }

  function renderQC() {
    const r = qcResult(), c = qcCounts();
    const v = audVerdict(Number(qcState.will) || 0);
    return `
      <div class="page-head">
        <div><h1>🛡️ 독립 QC · 24인 시사회</h1><p>제작팀의 "다 됐어요"는 PASS가 아닙니다. 게이트를 눌러 PASS/FAIL을 표시하고, 도장과 시사회 카드를 복사해 쓰세요.</p></div>
      </div>

      <div class="qc-banner" style="--c:${r.color}">
        <span class="qb-ico">${r.ico}</span>
        <div><div class="qb-title">${esc(r.title)}</div><div class="qb-sub">${esc(r.sub)}</div></div>
        <div class="qb-nums">
          <div class="qc-num"><b style="color:#3ecb96">${c.pass}</b><small>PASS</small></div>
          <div class="qc-num"><b style="color:#f06661">${c.fail}</b><small>FAIL</small></div>
          <div class="qc-num"><b>${c.total - c.pass - c.fail}</b><small>미검사</small></div>
        </div>
      </div>

      <section class="sec">
        <div class="sec-head"><div><h2>① 10대 하드 게이트 (G-1 ~ G-10)</h2><div class="sec-sub">버튼을 누를 때마다 미검사 → PASS → FAIL 순서로 바뀝니다</div></div>
          <div class="page-actions"><button class="btn sm" data-act="gate-all-pass">모두 PASS</button><button class="btn sm ghost" data-act="gate-reset">초기화</button></div></div>
        <div class="gate-list">
          ${GATES.map((g) => { const st = qcState.gates[g.id] || ''; return `<div class="gate ${st}">
            <span class="gid">${g.id}</span>
            <div class="gate-main"><div class="gate-name">${esc(g.name)}</div><div class="gate-fail">FAIL 예시 · ${esc(g.fail)}</div></div>
            <button class="gate-btn" data-act="gate" data-id="${g.id}">${st === 'pass' ? 'PASS ✓' : st === 'fail' ? 'FAIL ✕' : '미검사'}</button>
          </div>`; }).join('')}
        </div>
      </section>

      <div class="qc-cols">
        <section class="qc-box card">
          <h3>② 검수 도장 4줄 템플릿</h3>
          <div class="hint">위 게이트 결과가 첫 줄에 자동 반영됩니다. 직접 확인한 내용만 적고, 확인 전 항목은 숨기지 말고 적습니다.</div>
          <div class="field"><label>검사 범위</label><input class="input" data-qc="scope" value="${esc(qcState.scope)}" placeholder="예: 1:14:24 영상 · 프레임 24컷 확인 · 자막 3종 · 출처 5건"></div>
          <div class="field"><label>발견·수정한 오류</label><input class="input" data-qc="fixed" value="${esc(qcState.fixed)}" placeholder="예: 0건 / LOOK 14 흰 배경 차렷 컷 교체 외 2건"></div>
          <div class="field"><label>미확인 항목</label><input class="input" data-qc="unk" value="${esc(qcState.unk)}" placeholder="없음 / 확인 전 상태 솔직 기재"></div>
          <div class="code-preview" id="stampPreview">${esc(stampText())}</div>
          <div class="btn-row"><button class="btn sm primary" data-act="copy-stamp">📋 도장 복사</button></div>
        </section>

        <section class="qc-box card">
          <h3>③ 가상 시청자 24인 시사회</h3>
          <div class="hint">6개 그룹 × 4명 = 24인 <b>시뮬레이션</b>. 실제 사람 조사가 아닙니다 — 보고할 때 항상 "가상 시청자 24인 시뮬레이션"으로 명시합니다.</div>
          <div class="aud-inputs">
            <div class="field"><label>계속 볼 의향 (0~24)</label><input class="input" type="number" min="0" max="24" step="1" data-qc="will" value="${Number(qcState.will) || 0}"></div>
            <div class="field"><label>재미 (0~10)</label><input class="input" type="number" min="0" max="10" step="0.1" data-qc="fun" value="${Number(qcState.fun).toFixed(1)}"></div>
            <div class="field"><label>유익 (0~10)</label><input class="input" type="number" min="0" max="10" step="0.1" data-qc="use" value="${Number(qcState.use).toFixed(1)}"></div>
          </div>
          <div class="aud-verdict" id="audVerdict" style="--c:${v.c}"><b id="audVerdictTxt" style="color:${v.c}">${v.e} ${v.t}</b><span id="audVerdictSub">${esc(v.sub)}</span></div>
          <div class="code-preview" id="audPreview">${esc(audText())}</div>
          <div class="btn-row"><button class="btn sm primary" data-act="copy-aud">📋 시사회 보고 카드 복사</button></div>
        </section>
      </div>

      <section class="sec">
        <div class="sec-head"><div><h2>👥 24인 패널 구성 (6그룹 × 4명)</h2><div class="sec-sub">그룹마다 보는 포인트가 다릅니다 — 편차를 솔직하게 기록하세요</div></div></div>
        <div class="aud-grid">
          ${AUD_GROUPS.map((g) => `<div class="aud-card" style="--c:${g.color}">
            <div class="aud-head">${g.icon} ${g.key}. ${esc(g.name)} <small>4명</small></div>
            <div class="aud-types">${g.types.map((t) => `<span class="aud-type">${esc(t)}</span>`).join('')}</div>
            <div class="aud-look">보는 포인트 · ${esc(g.look)}</div>
          </div>`).join('')}
        </div>
      </section>

      <section class="sec">
        <div class="sec-head"><div><h2>🔁 전담팀 최종 발행 파이프라인</h2></div></div>
        <div class="principle-grid">
          <div class="principle"><span class="pn">1</span><div><b>제작팀 완성</b> → <b>독립 QC 10대 하드 게이트 PASS</b></div></div>
          <div class="principle"><span class="pn">2</span><div><b>가상 시청자 24인 시사회</b> — 18명 이상 추천</div></div>
          <div class="principle"><span class="pn">3</span><div><b>대표님 최종 확인 / 발행</b> — 하드 스톱 4종 준수</div></div>
          <div class="principle"><span class="pn">※</span><div>하나라도 FAIL이면 즉시 제작팀 반려 — <b>우회·예외 금지</b></div></div>
        </div>
      </section>`;
  }

  function updateQCOutputs() {
    const sp = $('#stampPreview'); if (sp) sp.textContent = stampText();
    const ap = $('#audPreview'); if (ap) ap.textContent = audText();
    const w = Number(qcState.will) || 0;
    const v = audVerdict(w);
    const av = $('#audVerdict'); if (av) av.style.setProperty('--c', v.c);
    const vt = $('#audVerdictTxt'); if (vt) { vt.textContent = v.e + ' ' + v.t; vt.style.color = v.c; }
    const vs = $('#audVerdictSub'); if (vs) vs.textContent = v.sub;
  }

  /* ───────────────────────── 12. 뷰: 자료실 ───────────────────────── */
  function resHref(r) {
    if (r.metaOnly) return '';
    if (r.inApp && !r.url) return encodeURI(r.path);
    if (r.url) return r.url;
    if (CFG.deployed && r.doc) return 'docs/' + encodeURIComponent(r.doc);
    return '';
  }
  function renderResources() {
    const cat = ui.res.cat;
    const list = allResources().filter((r) => !cat || r.cat === cat);
    const countOf = (id) => allResources().filter((r) => r.cat === id).length;
    const cats = [{ id: '', name: '전체', icon: '📂', color: '#e3b654' }].concat(RES_CATS);
    return `
      <div class="page-head">
        <div><h1>📁 자료실 · 문서함</h1><p>전담팀 지침 · QC/시사회 · 회원 전용 치트시트 · 기술/연동 가이드 · 채널 링크 모음</p></div>
        <div class="page-actions"><button class="btn" data-act="new-res">＋ 링크 추가</button></div>
      </div>
      <div class="seg-row">
        ${cats.map((c) => `<button class="seg ${cat === c.id ? 'on' : ''}" data-act="f-rescat" data-v="${c.id}">${c.icon} ${esc(c.name)} <b>${c.id ? countOf(c.id) : allResources().length}</b></button>`).join('')}
      </div>
      <div class="res-grid" style="margin-top:14px">
        ${list.length ? list.map((r) => {
          const c = resCat(r.cat); const href = resHref(r);
          return `<article class="res-card card" style="--c:${c.color}">
            <div class="res-ico">${c.icon}</div>
            <div class="res-main">
              <div class="chip-row">${chip(c.name, c.color)}${r.metaOnly ? chip('메타 등록', '#5aa2ff') : ''}${r.custom ? chip('직접 추가', '#8b97ad') : ''}</div>
              <div class="res-title">${esc(r.title)}</div>
              <div class="res-desc">${esc(r.desc || '')}</div>
              ${(r.path || r.url) ? `<div class="res-path">${esc(r.path || r.url)}</div>` : ''}
              ${r.metaOnly ? `<div class="res-meta">📎 자료 카드 메타 등록 — 원문은 사내 문서함(<b>documents/</b>)에 보관 중이며, 이 화면에서는 경로만 안내합니다. (깨지는 문서 열기 버튼 없음)</div>` : ''}
              <div class="res-btns">
                ${href ? `<a class="btn sm" href="${esc(href)}" target="_blank" rel="noopener">열기 ↗</a>` : ''}
                ${(r.path) ? `<button class="btn sm ghost" data-act="copy-path" data-id="${r.id}">📋 경로 복사</button>` : ''}
                ${r.custom ? `<button class="btn sm danger" data-act="del-res" data-id="${r.id}">삭제</button>` : ''}
              </div>
            </div>
          </article>`;
        }).join('') : `<div class="empty">이 분류에는 아직 자료가 없습니다.</div>`}
      </div>`;
  }

  /* ───────────────────────── 12-B. 뷰: 회의방 ───────────────────────── */
  function chatTextHtml(text) {
    return esc(text).replace(/@(전체|김비서|김실장|꼼꼼이|노트북 어사이드|데스크탑 어사이드|클로드)/g, '<span class="chat-mention">@$1</span>');
  }
  function chatMsgHtml(m) {
    const a = chatActorInfo(m.author);
    const mine = m.author === ui.chat.actor;
    const st = CHAT_STATUS[m.status] || CHAT_STATUS['대기'];
    return `<div class="chat-msg ${mine ? 'mine' : ''}" data-mid="${esc(m.id)}">
      <div class="chat-bubble-wrap">
        <div class="chat-who">${mine ? `<b style="color:${a.c}">${esc(m.author)}</b><i class="av" style="--c:${a.c}">${esc(a.i)}</i>` : `<i class="av" style="--c:${a.c}">${esc(a.i)}</i><b style="color:${a.c}">${esc(m.author)}</b>`}</div>
        <div class="chat-bubble" style="--c:${a.c}">${chatTextHtml(m.text)}</div>
        <div class="chat-meta">
          <span class="chat-time">${fmtTime(m.createdAt)}</span>
          <button class="chat-status" data-act="chat-status" data-id="${esc(m.id)}" style="--c:${st.c}" title="눌러서 상태 변경 (대기 → 전달됨 → 완료)">${esc(m.status || '대기')}</button>
          <button class="chat-mini" data-act="chat-copy" data-id="${esc(m.id)}" title="메시지 복사" aria-label="메시지 복사">📋</button>
          <button class="chat-mini danger" data-act="chat-del" data-id="${esc(m.id)}" title="메시지 삭제" aria-label="메시지 삭제">🗑</button>
        </div>
      </div>
    </div>`;
  }
  function renderChat() {
    const actor = ui.chat.actor;
    const actorBtns = CHAT_ACTORS.map((a) => `<button class="seg ${actor === a.name ? 'on' : ''}" data-act="chat-actor" data-v="${esc(a.name)}"><span class="chat-dot" style="background:${a.c}"></span>${esc(a.name)}</button>`).join('');
    const mentionBtns = CHAT_MENTIONS.map((m) => `<button class="chat-mention-btn" data-act="chat-mention" data-v="${esc(m)}">${esc(m)}</button>`).join('');
    const msgs = (state.chat || []).slice().sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')) || String(a.id || '').localeCompare(String(b.id || '')));
    return `
      <div class="page-head">
        <div><h1>🏢 회의방</h1><p>대표님과 AI 팀이 10F 회의방에서 지시·보고를 주고받습니다. 메시지는 실시간으로 공유되고, 상태 태그를 눌러 <b>대기 → 전달됨 → 완료</b>로 바꿉니다.</p></div>
        <div class="page-actions">${msgs.length ? `<button class="btn sm danger" data-act="chat-clear">전체 지우기</button>` : ''}</div>
      </div>
      <div class="chat-banner">ℹ️ 외부 AI(꼼꼼이=@muse.ai 메일, 김비서·김실장·어사이드=브리지)는 자동 연동 시 순차 답글이 달립니다.</div>
      <div class="chat-panel card">
        <div class="chat-list" id="chatList" aria-live="polite">
          ${msgs.length ? msgs.map(chatMsgHtml).join('') : `<div class="chat-empty">아직 메시지가 없습니다.<br>아래에서 <b>@멘션</b>을 골라 첫 지시를 남겨 보세요.</div>`}
        </div>
        <div class="chat-compose">
          <div class="chat-row"><span class="chat-lbl">작성자</span><div class="seg-row chat-actors">${actorBtns}</div></div>
          <div class="chat-row"><span class="chat-lbl">멘션</span><div class="chat-mentions">${mentionBtns}</div></div>
          <div class="chat-input-row">
            <textarea class="textarea chat-input" id="chatInput" rows="2" placeholder="메시지 입력 · Enter 전송 / Shift+Enter 줄바꿈" aria-label="메시지 입력"></textarea>
            <button class="btn primary chat-send" data-act="chat-send">보내기</button>
          </div>
        </div>
      </div>`;
  }
  function sendChat() {
    const txt = String(ui.chat.draft || '').trim();
    if (!txt) { toast('메시지를 입력해 주세요'); const el = $('#chatInput'); if (el) el.focus(); return; }
    const m = { id: genId('m'), author: ui.chat.actor || '대표님', text: txt, status: '대기', createdAt: new Date().toISOString() };
    state.chat = state.chat || []; state.chat.push(m);
    ui.chat.draft = '';
    saveLocal(); fbSet('chat/messages/' + m.id, m);
    render(true); toast('메시지를 보냈어요');
    const el = $('#chatInput'); if (el) el.focus();
  }

  /* ───────────────────────── 12-C. 뷰: 팀6 · 전 채널 일일 분석팀 ───────────────────────── */
  /* 팀6 전용 스타일 — styles.css 는 건드리지 않고 여기서 한 번만 주입합니다.
   * (탭이 8개가 되어 모바일 하단 내비도 8칸으로 맞춥니다) */
  function injectTeam6Style() {
    if (document.getElementById('team6-style')) return;
    const st = document.createElement('style');
    st.id = 'team6-style';
    st.textContent = `
@media (max-width: 920px) { .bottomnav { grid-template-columns: repeat(8, minmax(0, 1fr)); } }
.t6-sum { position: relative; overflow: hidden; padding: 18px 20px 16px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--gold-line); box-shadow: var(--shadow-sm); }
.t6-sum::before { content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; background: linear-gradient(180deg, var(--gold2), var(--gold)); }
.t6-eyebrow { font-size: 11px; font-weight: 800; letter-spacing: .5px; color: var(--gold2); }
.t6-sum h2 { font-size: 20px; font-weight: 800; letter-spacing: -.4px; margin-top: 4px; line-height: 1.35; }
.t6-meta { display: flex; flex-wrap: wrap; gap: 5px 12px; margin-top: 7px; font-size: 12px; color: var(--muted); }
.t6-heads { list-style: none; margin: 13px 0 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.t6-heads li { display: flex; gap: 10px; align-items: flex-start; padding: 10px 12px; border-radius: 12px; background: var(--surface2); border: 1px solid var(--border); font-size: 14px; line-height: 1.55; }
.t6-heads .n { flex: 0 0 auto; width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; background: var(--gold-bg); color: var(--gold2); font-size: 11.5px; font-weight: 800; border: 1px solid var(--gold-line); }
.t6-paths { display: flex; flex-direction: column; gap: 6px; margin-top: 12px; }
.t6-path-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.t6-path-row .lbl { font-size: 11px; font-weight: 800; color: var(--dim); min-width: 62px; }
.t6-path { flex: 1 1 200px; min-width: 0; font-family: ui-monospace, Menlo, monospace; font-size: 11px; color: var(--dim); word-break: break-all; }
.t6-datebar { display: inline-flex; align-items: center; gap: 8px; }
.t6-datebar .lbl { font-size: 11.5px; font-weight: 800; color: var(--dim); letter-spacing: .3px; }
.t6-datebar .select { min-width: 170px; }
.t6-table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); box-shadow: var(--shadow-sm); }
.t6-table { width: 100%; min-width: 780px; border-collapse: collapse; font-size: 12.5px; }
.t6-table th { text-align: left; font-size: 11px; font-weight: 800; letter-spacing: .3px; color: var(--dim); padding: 11px 12px; border-bottom: 1px solid var(--border2); white-space: nowrap; background: var(--surface2); }
.t6-table td { padding: 11px 12px; border-bottom: 1px solid var(--border); vertical-align: top; line-height: 1.5; }
.t6-table tr:last-child td { border-bottom: 0; }
.t6-table .num { white-space: nowrap; font-variant-numeric: tabular-nums; font-weight: 700; }
.t6-table th:first-child, .t6-table td:first-child { white-space: nowrap; }
.t6-ch-name { font-weight: 800; font-size: 13px; }
.t6-handle { font-family: ui-monospace, Menlo, monospace; font-size: 11px; color: var(--dim); margin-top: 1px; }
.t6-note { color: var(--muted); min-width: 230px; }
.t6-fix-list { display: flex; flex-direction: column; gap: 8px; }
.t6-fix { display: flex; gap: 10px; align-items: flex-start; padding: 11px 13px; border-radius: 12px; background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--c, var(--border2)); }
.t6-fix .box { flex: 0 0 auto; width: 19px; height: 19px; border-radius: 6px; border: 1.5px solid var(--c); color: var(--c); display: grid; place-items: center; font-size: 11px; font-weight: 800; margin-top: 1px; }
.t6-fix .it { font-weight: 700; font-size: 13px; line-height: 1.45; }
.t6-fix .stt { font-size: 12px; margin-top: 2px; font-weight: 700; }
.t6-grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.t6-imp { padding: 15px 16px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow-sm); }
.t6-rk { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; background: var(--gold-bg); color: var(--gold2); border: 1px solid var(--gold-line); }
.t6-imp h3 { font-size: 14px; font-weight: 800; margin-top: 9px; line-height: 1.45; }
.t6-imp .why { font-size: 12.5px; margin-top: 9px; line-height: 1.55; }
.t6-imp .why b, .t6-imp .where b { font-size: 10.5px; font-weight: 800; color: var(--dim); letter-spacing: .3px; margin-right: 3px; }
.t6-imp .where { font-size: 11.5px; color: var(--muted); margin-top: 8px; line-height: 1.5; }
.t6-note-line { margin-top: 9px; font-size: 12px; color: var(--muted); }
.t6-meta-card { padding: 14px 16px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); }
.t6-meta-card .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 9px; }
.t6-meta-card .row:first-child { margin-top: 0; }
.t6-meta-card .k { font-size: 11px; font-weight: 800; color: var(--dim); letter-spacing: .3px; min-width: 58px; }
.t6-meta-card .v { font-size: 12.5px; color: var(--muted); flex: 1 1 220px; line-height: 1.5; }
@media (max-width: 920px) {
  .t6-grid3 { grid-template-columns: 1fr; }
  .t6-sum { padding: 15px 15px 14px 17px; }
  .t6-sum h2 { font-size: 17px; }
  .t6-heads li { font-size: 13px; padding: 9px 10px; }
}
/* 모바일: 채널 표를 가로 스크롤 대신 채널별 카드로 세로로 펼쳐 보여 줍니다 */
@media (max-width: 700px) {
  .t6-table-wrap { overflow: visible; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .t6-table { display: block; min-width: 0; width: 100%; }
  .t6-table thead { display: none; }
  .t6-table tbody { display: flex; flex-direction: column; gap: 10px; }
  .t6-table tr { display: block; padding: 12px 13px; border-radius: 14px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow-sm); }
  .t6-table td { display: flex; gap: 10px; align-items: flex-start; padding: 4px 0; border: 0; }
  .t6-table td::before { content: attr(data-label); flex: 0 0 64px; font-size: 10.5px; font-weight: 800; color: var(--dim); letter-spacing: .3px; padding-top: 2px; }
  .t6-table td:first-child { display: block; padding: 0 0 8px; margin-bottom: 4px; border-bottom: 1px solid var(--border); white-space: normal; }
  .t6-table td:first-child::before { display: block; margin-bottom: 2px; padding: 0; }
  .t6-table td.num { white-space: normal; }
  .t6-note { min-width: 0; }
}
`;
    document.head.appendChild(st);
  }

  function t6List(v) { return Array.isArray(v) ? v : []; }
  function t6Reports(t6) {
    const r = (t6 && t6.reports && typeof t6.reports === 'object') ? t6.reports : {};
    return Object.keys(r).filter((k) => r[k] && typeof r[k] === 'object').sort().reverse().map((k) => Object.assign({ _key: k }, r[k]));
  }
  /* 수정 항목 상태 문구 → 색·기호 (완료 ✓ 초록 / 문제 있음 ✕ 빨강 / 진행·미확인 ◐ 주황) */
  function t6FixTone(stateText) {
    const s = String(stateText || '').trim();
    if (!s) return { c: '#8b97ad', mark: '·' };
    if (/완료|정상|해결|확인됨/.test(s) && !/미완|미확인/.test(s)) return { c: '#3ecb96', mark: '✓' };
    if (/없음|미완|누락|0건|아닌|실패/.test(s)) return { c: '#f06661', mark: '✕' };
    return { c: '#f0b44c', mark: '◐' };
  }
  function t6HeadlineHtml(arr) {
    const list = t6List(arr);
    if (!list.length) return '';
    return `<ol class="t6-heads">${list.map((h, i) => `<li><span class="n">${i + 1}</span><span>${esc(h)}</span></li>`).join('')}</ol>`;
  }
  function t6PathRow(label, path, msg) {
    if (!path) return '';
    return `<div class="t6-path-row"><span class="lbl">${esc(label)}</span><span class="t6-path">${esc(path)}</span>
      <button class="btn sm ghost" data-act="team6-copy" data-copy="${esc(path)}" data-msg="${esc(msg)}">📋 복사</button></div>`;
  }

  function renderTeam6() {
    const live = storeMode === 'firebase' && fb.ready;
    const t6 = state.team6;
    const head = `
      <div class="page-head">
        <div><h1>📊 팀6 · 전 채널 일일 분석팀</h1><p>매일 09:10 KST, 운영 7개 채널의 공개 지표를 분석해 「무엇이 터졌고, 오늘 무엇을 고치거나 키울지」를 한 장으로 정리합니다 · 담당 김실장</p></div>
      </div>`;
    if (!t6 || typeof t6 !== 'object') {
      return `${head}
        <div class="empty">아직 불러온 팀6 일일분석 데이터가 없습니다.<br>
          ${live ? '실시간 공유에는 연결됐지만 <b>team6</b> 데이터가 아직 없습니다. 첫 자동 분석(매일 09:10 KST)이 올라오면 이곳에 표시됩니다.' : '지금은 <b>로컬 저장 모드</b>입니다. 실시간 공유에 연결되면 팀6 데이터가 자동으로 표시됩니다.'}</div>`;
    }

    const meta = (t6.meta && typeof t6.meta === 'object') ? t6.meta : {};
    const reports = t6Reports(t6);
    const latest0 = (t6.latest && typeof t6.latest === 'object') ? t6.latest : null;
    const selKey = (ui.team6.date && reports.some((r) => r._key === ui.team6.date)) ? ui.team6.date
      : (latest0 && latest0.date && reports.some((r) => r._key === latest0.date) ? latest0.date : (reports[0] ? reports[0]._key : ''));
    const rep = reports.find((r) => r._key === selKey) || null;
    const r0 = reports[0] || null;
    const latest = latest0 || (r0 ? { date: r0.date || r0._key, no: r0.no, title: r0.title, headline: r0.headline, url: r0.reportPath, desktop: r0.desktopPath, updatedAt: r0.createdAt } : null);

    /* ① 상단 요약 카드 — team6.latest */
    const latestHtml = latest ? `
      <section class="t6-sum">
        <div class="t6-eyebrow">LATEST · 팀6 최신 보고서</div>
        <h2>${esc(latest.title || '')}</h2>
        <div class="t6-meta">
          ${latest.date ? `<span>📅 ${esc(latest.date)}</span>` : ''}
          ${latest.no != null ? `<span>🔖 ${esc(latest.no)}호</span>` : ''}
          ${latest.updatedAt ? `<span>🔄 ${esc(fmtTime(latest.updatedAt))}</span>` : ''}
          ${t6List(meta.channels).length ? `<span>📺 전 채널 ${t6List(meta.channels).length}개</span>` : ''}
          ${meta.schedule ? `<span>🕘 ${esc(meta.schedule)}</span>` : ''}
        </div>
        ${t6HeadlineHtml(latest.headline)}
        <div class="t6-paths">
          ${t6PathRow('원문 경로', latest.url, '원문 경로를 복사했어요')}
          ${t6PathRow('데스크탑', latest.desktop, '데스크탑 경로를 복사했어요')}
        </div>
      </section>` : '';

    /* ② 날짜 선택 (기본: 최신 보고서) */
    const dateBar = reports.length ? `
      <label class="t6-datebar"><span class="lbl">보고서 날짜</span>
        <select class="select" id="team6Date" aria-label="보고서 날짜 선택">
          ${reports.map((r) => `<option value="${esc(r._key)}" ${r._key === selKey ? 'selected' : ''}>${esc(r._key)}${r.no != null ? ' · ' + esc(r.no) + '호' : ''}</option>`).join('')}
        </select>
      </label>` : '';

    /* ③ 선택한 보고서 본문 */
    let detailHtml = '';
    if (rep) {
      const repHead = rep.title || ((rep.date || rep._key) + (rep.no != null ? ' · ' + rep.no + '호' : ''));
      const sameHeadline = latest && JSON.stringify(t6List(rep.headline)) === JSON.stringify(t6List(latest.headline));
      const chs = t6List(rep.channels);
      const chTable = chs.length ? `
        <div class="t6-table-wrap">
          <table class="t6-table">
            <thead><tr><th>채널</th><th>구독자</th><th>영상 수</th><th>최신 영상</th><th>조회 합</th><th>메모</th></tr></thead>
            <tbody>
              ${chs.map((c) => `<tr>
                <td data-label="채널"><div><div class="t6-ch-name">${esc(c && c.name != null ? c.name : '')}</div><div class="t6-handle">${esc(c && c.handle != null ? c.handle : '')}</div></div></td>
                <td class="num" data-label="구독자">${esc(c && c.subscribers != null ? c.subscribers : '—')}</td>
                <td class="num" data-label="영상 수">${esc(c && c.videos != null ? c.videos : '—')}</td>
                <td class="num" data-label="최신 영상">${esc(c && c.latest != null ? c.latest : '—')}</td>
                <td class="num" data-label="조회 합">${esc(c && c.viewSum != null ? c.viewSum : '—')}</td>
                <td class="t6-note" data-label="메모">${esc(c && c.note != null ? c.note : '')}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>` : `<div class="empty">이 보고서에는 채널 지표가 없습니다.</div>`;

      const fixes = t6List(rep.fixes);
      const fixHtml = fixes.length ? `<div class="t6-fix-list">${fixes.map((f) => {
        const tone = t6FixTone(f && f.state);
        return `<div class="t6-fix" style="--c:${tone.c}">
          <span class="box">${tone.mark}</span>
          <div><div class="it">${esc(f && f.item != null ? f.item : '')}</div><div class="stt" style="color:${tone.c}">${esc(f && f.state != null ? f.state : '')}</div></div>
        </div>`;
      }).join('')}</div>` : `<div class="empty">이 보고서에 수정 항목이 없습니다.</div>`;

      const imps = t6List(rep.improvements);
      const impHtml = imps.length ? `<div class="t6-grid3">${imps.map((im, i) => `<article class="t6-imp">
          <div class="t6-rk">개선안 ${esc(im && im.rank != null ? im.rank : i + 1)}</div>
          <h3>${esc(im && im.title != null ? im.title : '')}</h3>
          ${im && im.why ? `<div class="why"><b>근거</b>${esc(im.why)}</div>` : ''}
          ${im && im.where ? `<div class="where"><b>적용</b>${esc(im.where)}</div>` : ''}
        </article>`).join('')}</div>${rep.improvementsNote ? `<div class="t6-note-line">${esc(rep.improvementsNote)}</div>` : ''}` : `<div class="empty">등록된 개선안이 없습니다.</div>`;

      const unv = t6List(rep.unverified);
      const unvHtml = unv.length ? `<div class="chip-row">${unv.map((u) => chip('⚠️ ' + (typeof u === 'string' ? u : (u && u.item) || ''), '#f0b44c')).join('')}</div>` : `<div class="muted" style="font-size:12.5px">미확인 항목 없음</div>`;

      detailHtml = `
        ${sameHeadline ? '' : `<section class="sec"><div class="sec-head"><div><h2>🎯 ${esc(repHead)} 핵심 3줄</h2></div></div>${t6HeadlineHtml(rep.headline)}</section>`}
        <section class="sec">
          <div class="sec-head"><div><h2>📺 채널 7곳 한눈에</h2><div class="sec-sub">${esc(rep.date || rep._key)} 기준 공개 지표 · 최신 영상·조회 합은 채널별 공개 수치</div></div></div>
          ${chTable}
        </section>
        <section class="sec">
          <div class="sec-head"><div><h2>🛠️ 수정 체크리스트</h2><div class="sec-sub">${fixes.length}건 · 상태 문구 기준 자동 색 구분 (✓ 완료 / ◐ 진행·미확인 / ✕ 문제 있음)</div></div></div>
          ${fixHtml}
        </section>
        <section class="sec">
          <div class="sec-head"><div><h2>🚀 오늘의 개선안 ${imps.length}가지</h2><div class="sec-sub">무엇을, 왜, 어디에서 고치거나 키울지</div></div></div>
          ${impHtml}
        </section>
        <section class="sec">
          <div class="sec-head"><div><h2>⚠️ 미확인 항목</h2><div class="sec-sub">이번 회차에 확인하지 못한 지표 — 다음 회차 확인 대상</div></div></div>
          ${unvHtml}
        </section>
        <section class="sec">
          <div class="sec-head"><div><h2>📄 원문 · 경로</h2><div class="sec-sub">${esc(rep.createdAt ? '작성 ' + fmtTime(rep.createdAt) : '')}</div></div></div>
          <div class="t6-meta-card">
            ${t6PathRow('원문 경로', rep.reportPath || '', '원문 경로를 복사했어요') || ''}
            ${t6PathRow('데스크탑', rep.desktopPath || '', '데스크탑 경로를 복사했어요') || ''}
            ${!rep.reportPath && !rep.desktopPath ? `<div class="muted" style="font-size:12.5px">저장된 경로가 없습니다.</div>` : ''}
          </div>
        </section>`;
    } else if (reports.length === 0 && latest) {
      detailHtml = `<section class="sec"><div class="empty">날짜별 상세 보고서는 아직 없고, 최신 요약만 있습니다.</div></section>`;
    }

    /* ④ 메타 정보 */
    const metaRows = [
      meta.channels && t6List(meta.channels).length ? `<div class="row"><span class="k">대상 채널</span><div class="chip-row">${t6List(meta.channels).map((c) => chip(typeof c === 'string' ? c : (c && c.name) || '', '#5aa2ff')).join('')}</div></div>` : '',
      meta.rule ? `<div class="row"><span class="k">운영 원칙</span><span class="v">${esc(meta.rule)}</span></div>` : '',
      meta.source ? `<div class="row"><span class="k">출처</span><span class="v">${esc(meta.source)}</span></div>` : '',
      (meta.createdAt || meta.updatedAt) ? `<div class="row"><span class="k">이력</span><span class="v">${meta.createdAt ? '시작 ' + esc(fmtTime(meta.createdAt)) : ''}${meta.createdAt && meta.updatedAt ? ' · ' : ''}${meta.updatedAt ? '갱신 ' + esc(fmtTime(meta.updatedAt)) : ''}</span></div>` : ''
    ].filter(Boolean).join('');
    const metaHtml = `<section class="sec">
        <div class="sec-head"><div><h2>🗂️ 팀6 운영 정보</h2><div class="sec-sub">${esc(meta.owner || '김실장')} · ${esc(meta.schedule || '매일 09:10 KST')} · ${esc(meta.timezone || 'Asia/Seoul')}${meta.version ? ' · v' + esc(meta.version) : ''}</div></div></div>
        <div class="t6-meta-card">${metaRows || `<div class="muted" style="font-size:12.5px">운영 정보가 없습니다.</div>`}</div>
      </section>`;

    return `${head}
      ${latestHtml}
      <section class="sec">
        <div class="sec-head"><div><h2>📅 날짜별 보고서</h2><div class="sec-sub">${reports.length ? `누적 ${reports.length}회차 · ${esc(selKey)}${rep && rep.no != null ? ' ' + esc(rep.no) + '호' : ''}` : '아직 날짜별 보고서가 없습니다'}</div></div>${dateBar}</div>
        ${detailHtml}
      </section>
      ${metaHtml}`;
  }

  /* ───────────────────────── 12-D. 뷰: 팀7 · 법무·컴플라이언스팀 ───────────────────────── */
  function injectTeam7Style() {
    if (document.getElementById('team7-style')) return;
    const st = document.createElement('style');
    st.id = 'team7-style';
    st.textContent = `
@media (max-width: 920px) { .bottomnav { grid-template-columns: repeat(9, minmax(0, 1fr)); } }
.t7-banner { padding: 16px 18px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--gold-line); border-left: 4px solid var(--gold2); box-shadow: var(--shadow-sm); }
.t7-banner .eyebrow { font-size: 11px; font-weight: 800; letter-spacing: .5px; color: var(--gold2); }
.t7-banner h2 { font-size: 19px; font-weight: 800; margin-top: 4px; line-height: 1.4; }
.t7-banner p { font-size: 12.5px; color: var(--muted); margin-top: 6px; line-height: 1.55; }
.t7-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
@media (max-width: 720px) { .t7-grid { grid-template-columns: 1fr; } }
.t7-card { padding: 14px 16px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow-sm); }
.t7-pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; border: 1px solid var(--c, var(--border2)); color: var(--c, var(--muted)); }
.t7-card h3 { font-size: 14.5px; font-weight: 800; margin-top: 8px; }
.t7-card .sum { font-size: 12.5px; color: var(--muted); margin-top: 5px; line-height: 1.5; }
.t7-card ul, .t7-steps { margin: 8px 0 0; padding-left: 18px; font-size: 12.5px; line-height: 1.55; }
.t7-card li, .t7-steps li { margin-top: 3px; }
.t7-fail { margin-top: 8px; font-size: 11.5px; color: var(--muted); line-height: 1.5; }
.t7-fail b { color: #f06661; }
.t7-table { width: 100%; border-collapse: collapse; font-size: 12.5px; min-width: 720px; }
.t7-table th { text-align: left; font-size: 11px; font-weight: 800; color: var(--dim); padding: 9px 10px; border-bottom: 1px solid var(--border2); background: var(--surface2); white-space: nowrap; }
.t7-table td { padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; line-height: 1.5; }
.t7-table tr:last-child td { border-bottom: 0; }
.t7-code { font-family: ui-monospace, Menlo, monospace; font-size: 11.5px; background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; line-height: 1.5; word-break: break-word; }
.t7-notice { display: flex; gap: 8px; align-items: flex-start; padding: 9px 11px; border-radius: 10px; background: var(--surface2); border: 1px solid var(--border); margin-top: 7px; }
.t7-notice .lbl { flex: 0 0 150px; font-size: 11px; font-weight: 800; color: var(--dim); }
.t7-notice .txt { flex: 1 1 auto; font-size: 12px; line-height: 1.5; }
`;
    document.head.appendChild(st);
  }

  function t7S(v) { return v == null ? '' : String(v); }
  function t7Tone(code) { return code === 'RED' ? '#f06661' : (code === 'AMBER' ? '#f0b44c' : '#3ecb96'); }

  function renderTeam7() {
    const live = storeMode === 'firebase' && fb.ready;
    const t7 = state.team7;
    const head = `
      <div class="page-head">
        <div><h1>⚖️ 팀7 · 법무·컴플라이언스팀</h1><p>업로드 전 법무·컴플라이언스 6대 영역(G-22)을 사전 점검합니다 · 담당 김실장 · 사전 리스크 탐지·체크리스트 검수(최종 법률 자문 아님)</p></div>
      </div>`;
    if (!t7 || typeof t7 !== 'object') {
      return `${head}<div class="empty">아직 불러온 팀7 데이터가 없습니다.<br>${live ? '실시간 공유에는 연결됐지만 <b>team7</b> 데이터가 아직 없습니다.' : '지금은 <b>로컬 저장 모드</b>입니다.'}</div>`;
    }
    const meta = (t7.meta && typeof t7.meta === 'object') ? t7.meta : {};
    const ck = (t7.checklist && typeof t7.checklist === 'object') ? t7.checklist : {};
    const es = (t7.escalation_rules && typeof t7.escalation_rules === 'object') ? t7.escalation_rules : {};
    const am = (t7.ai_music_manual && typeof t7.ai_music_manual === 'object') ? t7.ai_music_manual : {};
    const amSec = (am.sections && typeof am.sections === 'object') ? am.sections : {};

    const banner = `
      <section class="t7-banner">
        <div class="eyebrow">LEGAL &amp; COMPLIANCE · 팀7</div>
        <h2>${esc(t7S(meta.name || '팀7 · 법무·컴플라이언스팀'))}</h2>
        <p>${esc(t7S(meta.role || '사전 리스크 탐지·체크리스트 검수'))}</p>
        <p>${esc(t7S(meta.boundary || '실제 소송·법적 분쟁·최종 법률 자문은 외부 변호사 확인 대상으로 분리 표시'))}</p>
        <div class="chip-row" style="margin-top:10px">
          ${chip('QC ' + (meta.qcVersion || 'v2.2'), '#3ecb96')}${chip('게이트 ' + (meta.gate || 'G-22'), '#e3b654')}${chip('6대 영역 68~73항목', '#5aa2ff')}${chip('AI 음악 매뉴얼 v' + (am.version || '1.0'), '#9d82f7')}
        </div>
      </section>`;

    const areas = t6List(ck.areas);
    const areasHtml = areas.length ? `<div class="t7-grid">${areas.map((a) => `
      <article class="t7-card">
        <span class="t7-pill" style="--c:#e3b654">${esc(t7S(a.no))}항목 · ${esc(t7S(a.name))}</span>
        <div class="sum">${esc(t7S(a.summary))}</div>
        <ul>${t6List(a.checks).map((c) => `<li>${esc(t7S(c))}</li>`).join('')}</ul>
        ${t6List(a.fail).length ? `<div class="t7-fail"><b>즉시 반려:</b> ${esc(t6List(a.fail).join(' / '))}</div>` : ''}
      </article>`).join('')}</div>`
      : `<div class="empty">체크리스트 데이터가 없습니다.</div>`;

    const levels = t6List(es.levels);
    const levelsHtml = levels.length ? `<div class="t7-grid">${levels.map((l) => `
      <article class="t7-card">
        <span class="t7-pill" style="--c:${t7Tone(l.code)}">${esc(t7S(l.code))} · ${esc(t7S(l.name))}</span>
        <div class="sum">${esc(t7S(l.action))}</div>
        ${t6List(l.examples).length ? `<ul>${t6List(l.examples).map((x) => `<li>${esc(t7S(x))}</li>`).join('')}</ul>` : ''}
      </article>`).join('')}</div>` : '';

    const trig = t6List(es.triggers);
    const trigHtml = trig.length ? `<div class="t6-table-wrap"><table class="t7-table">
      <thead><tr><th>코드</th><th>트리거</th><th>24시간 내 초기 대응</th><th>확인 창구</th></tr></thead>
      <tbody>${trig.map((x) => `<tr><td><b>${esc(t7S(x.id))}</b></td><td>${esc(t7S(x.trigger))}</td><td>${esc(t7S(x.first24h))}</td><td>${esc(t7S(x.escalateTo))}</td></tr>`).join('')}</tbody>
      </table></div>` : '';

    const ev = (amSec.evidenceArchive && typeof amSec.evidenceArchive === 'object') ? amSec.evidenceArchive : {};
    const evHtml = t6List(ev.items).length ? `<div class="t7-card"><div class="sum">${esc(t7S(ev.rule))}</div>
      <ul>${t6List(ev.items).map((it) => `<li><b>${esc(t7S(it.no))} ${esc(t7S(it.name))}</b> — ${esc(t7S(it.desc))}</li>`).join('')}</ul>
      ${t6List(ev.forbidden).length ? `<div class="t7-fail"><b>금지:</b> ${esc(t6List(ev.forbidden).join(' / '))}</div>` : ''}</div>` : '';

    const mon = (amSec.monitoring && typeof amSec.monitoring === 'object') ? amSec.monitoring : {};
    const monHtml = t6List(mon.sources).length ? `<div class="t6-table-wrap"><table class="t7-table">
      <thead><tr><th>구분</th><th>확인할 것</th><th>확인처</th></tr></thead>
      <tbody>${t6List(mon.sources).map((s) => `<tr><td><b>${esc(t7S(s.group))}</b></td><td>${esc(t7S(s.what))}</td><td>${esc(t7S(s.where))}</td></tr>`).join('')}</tbody>
      </table></div>` : '';

    const lab = (amSec.labelingPrevention && typeof amSec.labelingPrevention === 'object') ? amSec.labelingPrevention : {};
    const labHtml = (t6List(lab.ytAiLabelTriggers).length || t6List(lab.soundAlikeChecks).length) ? `<div class="t7-card">
      <h3>YouTube AI 사용 '예' 기준</h3>
      <ul>${t6List(lab.ytAiLabelTriggers).map((x) => `<li>${esc(t7S(x))}</li>`).join('')}</ul>
      <h3 style="margin-top:12px">사운드알라이크·사칭 금지 체크</h3>
      <ul>${t6List(lab.soundAlikeChecks).map((x) => `<li>${esc(t7S(x))}</li>`).join('')}</ul>
      ${lab.noticeTemplate ? `<div class="t7-notice"><span class="lbl">설명란 고지 문구</span><span class="txt">${esc(t7S(lab.noticeTemplate))}</span><button class="btn sm ghost" data-act="team7-copy" data-copy="${esc(t7S(lab.noticeTemplate))}" data-msg="고지 문구를 복사했어요">📋 복사</button></div>` : ''}
      </div>` : '';

    const con = t6List(amSec.contingency);
    const conHtml = con.length ? `<div class="t7-grid">${con.map((c) => `
      <article class="t7-card">
        <span class="t7-pill" style="--c:#f0b44c">${esc(t7S(c.id))} · 비상 대응</span>
        <h3>${esc(t7S(c.case))}</h3>
        <ol class="t7-steps">${t6List(c.steps).map((s) => `<li>${esc(t7S(s))}</li>`).join('')}</ol>
        ${c.escalation ? `<div class="t7-fail"><b>에스컬레이션:</b> ${esc(t7S(c.escalation))}</div>` : ''}
      </article>`).join('')}</div>` : '';

    const amEsc = (amSec.escalation && typeof amSec.escalation === 'object') ? amSec.escalation : {};
    const amEscHtml = (t6List(amEsc.triggers).length || t6List(amEsc.prepare).length) ? `<div class="t7-card">
      ${t6List(amEsc.triggers).length ? `<div class="chip-row">${t6List(amEsc.triggers).map((x) => chip(t7S(x), '#f06661')).join('')}</div>` : ''}
      ${t6List(amEsc.prepare).length ? `<div class="sub" style="margin-top:10px;font-size:12px;font-weight:800;color:var(--dim)">상담 준비물</div><ul>${t6List(amEsc.prepare).map((x) => `<li>${esc(t7S(x))}</li>`).join('')}</ul>` : ''}
      ${amEsc.note ? `<div class="t7-fail">${esc(t7S(amEsc.note))}</div>` : ''}
      </div>` : '';

    const notices = t6List(ck.notices);
    const noticesHtml = notices.length ? `<div class="t7-card">${notices.map((n) => `
      <div class="t7-notice"><span class="lbl">${esc(t7S(n.label))}</span><span class="txt">${esc(t7S(n.text))}</span>
      <button class="btn sm ghost" data-act="team7-copy" data-copy="${esc(t7S(n.text))}" data-msg="고지 문구를 복사했어요">📋 복사</button></div>`).join('')}</div>` : '';

    const metaRows = [
      meta.schedule ? `<div class="row"><span class="k">운영</span><span class="v">${esc(t7S(meta.schedule))}</span></div>` : '',
      meta.source ? `<div class="row"><span class="k">근거</span><span class="v">${esc(t7S(meta.source))}</span></div>` : '',
      meta.updatedAt ? `<div class="row"><span class="k">갱신</span><span class="v">${esc(fmtTime(meta.updatedAt))}</span></div>` : ''
    ].filter(Boolean).join('');
    const metaHtml = `<section class="sec"><div class="sec-head"><div><h2>🗂️ 팀7 운영 정보</h2><div class="sec-sub">${esc(t7S(meta.owner || '김실장'))} · ${esc(t7S(meta.timezone || 'Asia/Seoul'))}${meta.version ? ' · v' + esc(t7S(meta.version)) : ''}</div></div></div>
      <div class="t6-meta-card">${metaRows || '<div class="muted" style="font-size:12.5px">운영 정보가 없습니다.</div>'}</div></section>`;

    return `${head}${banner}
      <section class="sec"><div class="sec-head"><div><h2>🛡️ G-22 법무·컴플라이언스 6대 영역</h2><div class="sec-sub">업로드 전 필수 — 하나라도 ×면 반려 · 세부 68~73항목</div></div></div>${areasHtml}</section>
      ${levelsHtml ? `<section class="sec"><div class="sec-head"><div><h2>🚦 판정 등급</h2><div class="sec-sub">적색(중지) / 황색(수정 후 통과) / 녹색(통과)</div></div></div>${levelsHtml}</section>` : ''}
      ${noticesHtml ? `<section class="sec"><div class="sec-head"><div><h2>📋 고지 문구 모음</h2><div class="sec-sub">복사해서 설명란·고정댓글에 붙여 넣기</div></div></div>${noticesHtml}</section>` : ''}
      ${trigHtml ? `<section class="sec"><div class="sec-head"><div><h2>⚖️ 외부 변호사 확인 대상 — 에스컬레이션 기준</h2><div class="sec-sub">${esc(t7S(es.boundary || ''))}</div></div></div>${trigHtml}</section>` : ''}
      ${(evHtml || monHtml || labHtml || conHtml || amEscHtml) ? `<section class="sec"><div class="sec-head"><div><h2>🎵 AI 음악 컴플라이언스 · 비상 대응 매뉴얼</h2><div class="sec-sub">${esc(t7S(am.title || ''))} · v${esc(t7S(am.version || ''))} · ${esc(t7S(am.principle || ''))}</div></div></div>
        ${evHtml ? `<div class="sec-sub" style="margin:4px 0 8px;font-size:12.5px;font-weight:800">① 증빙 아카이빙(매 곡 필수)</div>${evHtml}` : ''}
        ${monHtml ? `<div class="sec-sub" style="margin:14px 0 8px;font-size:12.5px;font-weight:800">② 플랫폼별 정책 모니터링(매주 월요일)</div>${monHtml}` : ''}
        ${labHtml ? `<div class="sec-sub" style="margin:14px 0 8px;font-size:12.5px;font-weight:800">③ 표기·분쟁 예방</div>${labHtml}` : ''}
        ${conHtml ? `<div class="sec-sub" style="margin:14px 0 8px;font-size:12.5px;font-weight:800">④ 비상 플랜(컨틴전시)</div>${conHtml}` : ''}
        ${amEscHtml ? `<div style="margin-top:14px">${amEscHtml}</div>` : ''}
      </section>` : ''}
      ${metaHtml}`;
  }

  /* ───────────────────────── 12-E. 뷰: 팀8 · 댓글·커뮤니티 소통팀 ───────────────────────── */
  function injectTeam8Style() {
    if (document.getElementById('team8-style')) return;
    const st = document.createElement('style');
    st.id = 'team8-style';
    st.textContent = `
@media (max-width: 920px) { .bottomnav { grid-template-columns: repeat(10, minmax(0, 1fr)); } }
.t8-banner { padding: 16px 18px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--gold-line); border-left: 4px solid #5aa2ff; box-shadow: var(--shadow-sm); }
.t8-banner .eyebrow { font-size: 11px; font-weight: 800; letter-spacing: .5px; color: #5aa2ff; }
.t8-banner h2 { font-size: 19px; font-weight: 800; margin-top: 4px; line-height: 1.4; }
.t8-banner p { font-size: 12.5px; color: var(--muted); margin-top: 6px; line-height: 1.55; }
.t8-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 720px) { .t8-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.t8-stat { padding: 12px 14px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); }
.t8-stat .k { font-size: 11px; font-weight: 800; color: var(--dim); }
.t8-stat .v { font-size: 20px; font-weight: 800; margin-top: 3px; }
.t8-card { padding: 14px 16px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow-sm); }
.t8-pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; border: 1px solid var(--c, var(--border2)); color: var(--c, var(--muted)); }
.t8-item { padding: 12px 14px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border); }
.t8-item .who { font-size: 11.5px; color: var(--dim); font-weight: 800; }
.t8-item .cmt { font-size: 12.5px; margin-top: 5px; line-height: 1.5; }
.t8-item .draft { margin-top: 8px; padding: 9px 11px; border-radius: 10px; background: var(--surface2); border: 1px solid var(--border); font-size: 12.5px; line-height: 1.55; }
.t8-item .act { margin-top: 8px; display: flex; gap: 8px; }
.t8-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 720px) { .t8-list { grid-template-columns: 1fr; } }
.t8-table { width: 100%; border-collapse: collapse; font-size: 12.5px; min-width: 720px; }
.t8-table th { text-align: left; font-size: 11px; font-weight: 800; color: var(--dim); padding: 9px 10px; border-bottom: 1px solid var(--border2); background: var(--surface2); white-space: nowrap; }
.t8-table td { padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; line-height: 1.5; }
.t8-table tr:last-child td { border-bottom: 0; }
`;
    document.head.appendChild(st);
  }

  function t8S(v) { return v == null ? '' : String(v); }
  function t8Tone(code) { return String(code || '').charAt(0) === 'A' ? '#3ecb96' : String(code || '').charAt(0) === 'B' ? '#5aa2ff' : String(code || '').charAt(0) === 'C' ? '#f0b44c' : String(code || '').charAt(0) === 'D' ? '#f06661' : String(code || '').charAt(0) === 'E' ? '#9d82f7' : '#8a8f98'; }

  function renderTeam8() {
    const live = storeMode === 'firebase' && fb.ready;
    const t8 = state.team8;
    const head = `
      <div class="page-head">
        <div><h1>💬 팀8 · 댓글·커뮤니티 소통팀</h1><p>매일 09:20 미답변 댓글 스캔 → 채널별 말투 답변 초안 → 09:30 팀4 소재 전달 · 담당 김실장 · 초기 안정화: 승인 후 게시(실제 게시 0건)</p></div>
      </div>`;
    if (!t8 || typeof t8 !== 'object') {
      return `${head}<div class="empty">아직 불러온 팀8 데이터가 없습니다.<br>${live ? '실시간 공유에는 연결됐지만 <b>team8</b> 데이터가 아직 없습니다.' : '지금은 <b>로컬 저장 모드</b>입니다.'}</div>`;
    }
    const meta = (t8.meta && typeof t8.meta === 'object') ? t8.meta : {};
    const latest = (t8.latest && typeof t8.latest === 'object') ? t8.latest : {};
    const dqAll = (t8.draft_queue && typeof t8.draft_queue === 'object') ? t8.draft_queue : {};
    const dqKey = latest.date || Object.keys(dqAll).sort().slice(-1)[0] || '';
    const dq = (dqAll[dqKey] && typeof dqAll[dqKey] === 'object') ? dqAll[dqKey] : {};
    const st = (latest.stats && typeof latest.stats === 'object') ? latest.stats : {};
    const items = t6List(dq.items), hold = t6List(dq.hold), handoff = t6List(dq.handoffTeam4), tones = t6List(meta.tones);

    const banner = `
      <section class="t8-banner">
        <div class="eyebrow">COMMUNITY &amp; COMMENTS · 팀8</div>
        <h2>${esc(t8S(meta.name || '팀8 · 댓글·커뮤니티 소통팀'))}</h2>
        <p>${esc(t8S(meta.mission || ''))}</p>
        <p>${esc(t8S(meta.boundary || '안전 건은 승인 후 게시 · 위험·보류는 전융제 님 확인 · 법적·저작권은 팀7 에스컬레이션'))}</p>
        <div class="chip-row" style="margin-top:10px">
          ${chip('매일 09:20', '#5aa2ff')}${chip('7채널', '#e3b654')}${chip('미답변 ' + t8S(st.unanswered) + '건', '#f0b44c')}${chip('초안 ' + t8S(st.drafts) + '건 · 승인대기', '#3ecb96')}
        </div>
      </section>`;

    const statsHtml = `<div class="t8-grid">
      <div class="t8-stat"><div class="k">전체 스레드</div><div class="v">${esc(t8S(st.threads))}</div></div>
      <div class="t8-stat"><div class="k">시청자 댓글</div><div class="v">${esc(t8S(st.viewer))}</div></div>
      <div class="t8-stat"><div class="k">채널 답글 있음</div><div class="v">${esc(t8S(st.replied))}</div></div>
      <div class="t8-stat"><div class="k">미답변</div><div class="v">${esc(t8S(st.unanswered))}</div></div>
      <div class="t8-stat"><div class="k">A-안전</div><div class="v">${esc(t8S(st.safeA))}</div></div>
      <div class="t8-stat"><div class="k">B-정보</div><div class="v">${esc(t8S(st.infoB))}</div></div>
      <div class="t8-stat"><div class="k">C-확인</div><div class="v">${esc(t8S(st.checkC))}</div></div>
      <div class="t8-stat"><div class="k">D-위험 · E-법무</div><div class="v">${esc(t8S(st.riskD))} · ${esc(t8S(st.legalE))}</div></div>
    </div>`;

    const headlineHtml = t6List(latest.headline).length ? `<div class="t8-card"><ol class="t7-steps">${t6List(latest.headline).map((h) => `<li>${esc(t8S(h))}</li>`).join('')}</ol></div>` : '';

    const tonesHtml = tones.length ? `<div class="t6-table-wrap"><table class="t8-table">
      <thead><tr><th>채널</th><th>핸들</th><th>말투</th><th>이모지</th></tr></thead>
      <tbody>${tones.map((x) => `<tr><td><b>${esc(t8S(x.channel))}</b></td><td>${esc(t8S(x.handle))}</td><td>${esc(t8S(x.tone))}</td><td>${esc(t8S(x.emoji))}</td></tr>`).join('')}</tbody></table></div>` : '';

    const itemsHtml = items.length ? `<div class="t8-list">${items.map((it) => `
      <article class="t8-item">
        <span class="t8-pill" style="--c:${t8Tone(it.code)}">${esc(t8S(it.id))} · ${esc(t8S(it.code))}</span> <span class="t8-pill" style="--c:var(--border2)">${esc(t8S(it.channel))}</span> <span class="t8-pill" style="--c:#f0b44c">${esc(t8S(it.status || '승인대기'))}</span>
        <div class="who" style="margin-top:6px">${esc(t8S(it.author))} · ${esc(t8S(it.time))} · ${esc(t8S(it.video))}</div>
        <div class="cmt">"${esc(t8S(it.comment))}"</div>
        <div class="draft">${esc(t8S(it.draft))}</div>
        <div class="act"><button class="btn sm ghost" data-act="team8-copy" data-copy="${esc(t8S(it.draft))}" data-msg="답변 초안을 복사했어요">📋 초안 복사</button></div>
      </article>`).join('')}</div>` : `<div class="empty">오늘의 초안이 없습니다.</div>`;

    const holdHtml = hold.length ? `<div class="t8-list">${hold.map((h) => `
      <article class="t8-item">
        <span class="t8-pill" style="--c:${t8Tone(h.code)}">${esc(t8S(h.id))} · ${esc(t8S(h.code))}</span> <span class="t8-pill" style="--c:#f06661">${esc(t8S(h.status || '보류'))}</span>
        <div class="who" style="margin-top:6px">${esc(t8S(h.channel))} · ${esc(t8S(h.author))} · ${esc(t8S(h.time))}</div>
        <div class="cmt">"${esc(t8S(h.comment))}"</div>
        <div class="t8-item" style="margin-top:8px;background:var(--surface2)"><b>사유</b> ${esc(t8S(h.reason))}</div>
      </article>`).join('')}</div>` : '';

    const handoffHtml = handoff.length ? `<div class="t6-table-wrap"><table class="t8-table">
      <thead><tr><th>#</th><th>채널</th><th>유형</th><th>원문</th><th>제안 키워드</th><th>우선순위</th></tr></thead>
      <tbody>${handoff.map((f) => `<tr><td><b>${esc(t8S(f.id))}</b></td><td>${esc(t8S(f.channel))}</td><td>${esc(t8S(f.kind))}</td><td>${esc(t8S(f.original))}</td><td>${esc(t6List(f.keywords).join(' · '))}</td><td>${esc(t8S(f.priority))}</td></tr>`).join('')}</tbody></table></div>` : '';

    const metaHtml = `<section class="sec"><div class="sec-head"><div><h2>🗂️ 팀8 운영 정보</h2><div class="sec-sub">${esc(t8S(meta.owner || '김실장'))} · ${esc(t8S(meta.timezone || 'Asia/Seoul'))}${meta.version ? ' · v' + esc(t8S(meta.version)) : ''}</div></div></div>
      <div class="t6-meta-card">
        <div class="row"><span class="k">운영</span><span class="v">${esc(t8S(meta.schedule || '매일 09:20 KST'))}</span></div>
        ${meta.source ? `<div class="row"><span class="k">근거</span><span class="v">${esc(t8S(meta.source))}</span></div>` : ''}
        ${meta.updatedAt ? `<div class="row"><span class="k">갱신</span><span class="v">${esc(fmtTime(meta.updatedAt))}</span></div>` : ''}
      </div></section>`;

    return `${head}${banner}
      <section class="sec"><div class="sec-head"><div><h2>📅 ${esc(t8S(latest.date || dqKey))} · ${esc(t8S(latest.no ? latest.no + '호' : ''))}</h2><div class="sec-sub">${esc(t8S(latest.approval || '승인 대기 · 실제 게시 0건'))}</div></div></div>
        ${statsHtml}${headlineHtml ? `<div style="margin-top:10px">${headlineHtml}</div>` : ''}
      </section>
      ${tonesHtml ? `<section class="sec"><div class="sec-head"><div><h2>🎭 7채널 톤앤매너</h2><div class="sec-sub">복붙 금지 · 짧은 공감 + 핵심 한 줄</div></div></div>${tonesHtml}</section>` : ''}
      <section class="sec"><div class="sec-head"><div><h2>📝 미답변 댓글 답변 초안 — 승인 대기 ${items.length}건</h2><div class="sec-sub">승인된 초안만 게시 · 초안을 눌러 복사</div></div></div>${itemsHtml}</section>
      ${holdHtml ? `<section class="sec"><div class="sec-head"><div><h2>⏸️ 보류·확인 필요 ${hold.length}건</h2><div class="sec-sub">자동 답변 금지 · 전융제 님 확인 목록</div></div></div>${holdHtml}</section>` : ''}
      ${handoffHtml ? `<section class="sec"><div class="sec-head"><div><h2>📨 팀4 전달 소재 ${handoff.length}건</h2><div class="sec-sub">매일 09:30 키워드 리서치 입력</div></div></div>${handoffHtml}</section>` : ''}
      ${metaHtml}`;
  }

  /* ───────────────────────── 13. 내비게이션 렌더 ───────────────────────── */
  function renderNav() {
    const confirm = state.posts.filter((p) => p.status === '컨펌').length;
    const sb = $('#sidebar');
    sb.innerHTML = `
      <div class="brand">
        ${logoSvg('side')}
        <div><div class="brand-name">리치맨 컴퍼니</div><div class="brand-sub">RICHMAN COMPANY</div></div>
      </div>
      <div class="nav-label">10F 사옥 보드 · 대표실</div>
      <nav class="nav">
        ${TABS.map((t) => `<button class="nav-item ${ui.tab === t.id ? 'on' : ''}" data-act="tab" data-tab="${t.id}">
          <span class="ic">${t.ic}</span><span>${esc(t.label)}</span>
          ${t.id === 'board' && confirm ? `<span class="nav-badge">${confirm}</span>` : ''}
        </button>`).join('')}
      </nav>
      <div class="side-foot">
        <span class="mode-badge"><i></i>로컬 저장 모드</span>
        <span class="side-ver">${esc(CFG.siteName)} v${esc(CFG.version)}</span>
      </div>`;
    updateModeBadge();

    const bn = $('#bottomnav');
    bn.innerHTML = TABS.map((t) => `<button class="bn-item ${ui.tab === t.id ? 'on' : ''}" data-act="tab" data-tab="${t.id}">
      <span class="ic">${t.ic}</span><span>${esc(t.bn)}</span>
      ${t.id === 'board' && confirm ? `<span class="bn-badge">${confirm}</span>` : ''}
    </button>`).join('');
  }

  function render(keepScroll) {
    if (!isUnlocked()) return;
    const sy = keepScroll ? window.scrollY : 0;
    const chatFocused = !!(document.activeElement && document.activeElement.id === 'chatInput');
    renderNav();
    const v = $('#view');
    let html = '';
    switch (ui.tab) {
      case 'floors': html = renderFloors(); break;
      case 'board': html = renderBoard(); break;
      case 'chat': html = renderChat(); break;
      case 'calendar': html = renderCalendar(); break;
      case 'qc': html = renderQC(); break;
      case 'resources': html = renderResources(); break;
      case 'team6': html = renderTeam6(); break;
      case 'team7': html = renderTeam7(); break;
      case 'team8': html = renderTeam8(); break;
      default: html = renderHome();
    }
    v.innerHTML = authGateHtml() + html;
    if (ui.tab === 'board') {
      const sel = $('#boardChannel'); if (sel) sel.addEventListener('change', (e) => { ui.board.channel = e.target.value; render(true); });
    }
    if (ui.tab === 'team6') {
      const sel = $('#team6Date'); if (sel) sel.addEventListener('change', (e) => { ui.team6.date = e.target.value; render(true); });
    }
    if (ui.tab === 'chat') {
      const ci = $('#chatInput');
      if (ci) {
        ci.value = ui.chat.draft || '';
        if (chatFocused) { ci.focus(); try { ci.setSelectionRange(ci.value.length, ci.value.length); } catch (e) {} }
      }
      const cl = $('#chatList'); if (cl) cl.scrollTop = cl.scrollHeight;
    }
    window.scrollTo({ top: sy });
  }

  function switchTab(tab, opts) {
    ui.tab = tab;
    opts = opts || {};
    if (tab === 'board' && opts.status !== undefined) ui.board.status = opts.status;
    if (tab === 'resources' && opts.rescat !== undefined) ui.res.cat = opts.rescat;
    render();
  }

  function openFloor(floorId, F) {
    ui.tab = 'floors';
    if (F) ui.floorOpen[floorId] = true;
    render();
    setTimeout(() => { const el = document.getElementById('floor-' + floorId); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 30);
  }
  /* ───────────────────────── 14. 모달 ───────────────────────── */
  function closeModal() { $('#modalRoot').innerHTML = ''; }

  function openPostModal(id) {
    const p = state.posts.find((x) => x.id === id);
    if (!p) return;
    const ch = chInfo(p.channel), st = STATUS[p.status] || { c: '#8b97ad' };
    const comments = p.comments || [];
    $('#modalRoot').innerHTML = `<div class="mb" data-act="close-modal-bg">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="m-head"><span class="m-eyebrow">${esc(p.floor || CH_FLOOR[p.channel] || '')} · ${esc(ch.name)} · ${esc(p.kind)}</span>
          <button class="icon-btn sm" data-act="close-modal" aria-label="닫기">✕</button></div>
        <h3>${esc(p.title)}</h3>
        <div class="chip-row">${statusChip(p.status)}${chip(p.floor + ' ' + ch.short, ch.accent)}
          ${p.needs ? chip(p.needs === '대표님' ? '대표님 컨펌' : '이사님 컨펌', p.needs === '대표님' ? '#f0b44c' : '#9d82f7') : ''}
          ${p.source === 'muse_mail' ? chip('📧 @muse.ai 메일 수집', '#e57ab0') : ''}
          <span class="spacer"></span><span class="post-time">${fmtTime(p.createdAt)}</span></div>
        <div class="post-full">${esc(p.body)}</div>
        <div class="who">${authorAvatar(p.author)} · 작성</div>
        <div class="status-row"><span class="lbl">상태 변경</span>
          ${STATUSES.map((s) => `<button class="seg ${p.status === s ? 'on' : ''}" data-act="set-status" data-id="${p.id}" data-v="${s}">${s}</button>`).join('')}
        </div>
        <div class="comments">
          <h4>💬 댓글 · 회신 ${comments.length}</h4>
          ${comments.map((c) => `<div class="c-item"><b>${esc(c.author)}</b>${esc(c.text)}<small>${fmtTime(c.at)}</small></div>`).join('')}
          <div class="c-form">
            <input class="input" id="commentInput" placeholder="댓글·회신 남기기" autocomplete="off">
            <select class="select" id="commentAuthor">${AUTHORS.map((a) => `<option ${a.name === (localStorage.getItem(LSK.author) || '김비서') ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}</select>
            <button class="btn sm primary" data-act="add-comment" data-id="${p.id}">등록</button>
          </div>
        </div>
        <div class="m-foot">
          <button class="btn sm" data-act="copy-post" data-id="${p.id}">📋 텍스트 복사</button>
          <button class="btn sm" data-act="pin-post" data-id="${p.id}">${p.pinned ? '📌 고정 해제' : '📌 상단 고정'}</button>
          <button class="btn sm danger" data-act="del-post" data-id="${p.id}">삭제</button>
          <span class="spacer"></span>
          <button class="btn sm" data-act="close-modal">닫기</button>
        </div>
      </div></div>`;
  }

  function newPostModal() {
    const lastAuthor = localStorage.getItem(LSK.author) || '김비서';
    $('#modalRoot').innerHTML = `<div class="mb" data-act="close-modal-bg">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="m-head"><span class="m-eyebrow">새 지시 · 글 등록</span><button class="icon-btn sm" data-act="close-modal" aria-label="닫기">✕</button></div>
        <h3>리치맨 컴퍼니 게시판에 올리기</h3>
        <div class="form-grid">
          <label>구분<select id="npKind">${KIND_LIST.map((k) => `<option ${k === '지시' ? 'selected' : ''}>${k}</option>`).join('')}</select></label>
          <label>작성자<select id="npAuthor">${AUTHORS.map((a) => `<option ${a.name === lastAuthor ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}</select></label>
          <label>채널<select id="npChannel">${CHANNELS.map((c) => `<option value="${c.id}" ${c.id === 'all' ? 'selected' : ''}>${esc(c.floor)} · ${esc(c.name)}</option>`).join('')}</select></label>
          <label>상태<select id="npStatus">${STATUSES.map((s) => `<option ${s === '대기' ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
          <label>확인 필요<select id="npNeeds"><option value="">없음</option><option value="대표님">대표님 컨펌</option><option value="이사님">이사님 컨펌</option></select></label>
          <label>중요 표시<select id="npPinned"><option value="">일반</option><option value="1">📌 상단 고정</option></select></label>
          <label class="full">제목<input class="input" id="npTitle" placeholder="예: 리치맨 포켓몬 데일리 뉴스 6호 — 이사님 컨펌 요청"></label>
          <label class="full">내용<textarea class="textarea" id="npBody" rows="5" placeholder="지시·할 일 내용을 적어 주세요. 민감정보(계좌·비밀번호·토큰)는 적지 않습니다."></textarea></label>
        </div>
        <div class="m-foot"><button class="btn primary" data-act="save-post">등록하기</button><button class="btn" data-act="close-modal">취소</button></div>
      </div></div>`;
    setTimeout(() => { const t = $('#npTitle'); if (t) t.focus(); }, 40);
  }

  function saveNewPost() {
    const title = ($('#npTitle').value || '').trim();
    if (!title) { toast('제목을 입력해 주세요'); try { $('#npTitle').focus(); } catch (e) {} return; }
    const channel = $('#npChannel').value;
    const author = $('#npAuthor').value;
    const p = {
      id: genId('p'), kind: $('#npKind').value, title: title, body: ($('#npBody').value || '').trim(),
      author: author, status: $('#npStatus').value, channel: channel, floor: channel === 'all' ? ($('#npKind').value === '검수' ? '6F' : '10F') : CH_FLOOR[channel],
      needs: $('#npNeeds').value, pinned: $('#npPinned').value === '1', createdAt: new Date().toISOString(), comments: []
    };
    try { localStorage.setItem(LSK.author, author); } catch (e) {}
    state.posts.unshift(p); saveLocal(); fbSet('posts/' + p.id, p);
    closeModal(); toast('게시글이 등록됐어요'); render();
  }

  function newEventModal() {
    const defDate = ui.cal.sel || isoDate(new Date());
    $('#modalRoot').innerHTML = `<div class="mb" data-act="close-modal-bg">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="m-head"><span class="m-eyebrow">발행 캘린더 · 일정 추가</span><button class="icon-btn sm" data-act="close-modal" aria-label="닫기">✕</button></div>
        <h3>단발 일정 등록</h3>
        <div class="form-grid">
          <label>날짜<input class="input" type="date" id="neDate" value="${esc(defDate)}"></label>
          <label>시간<input class="input" type="time" id="neTime" value="17:00"></label>
          <label class="full">채널<select id="neChannel">${CHANNELS.map((c) => `<option value="${c.id}">${esc(c.floor)} · ${esc(c.name)}</option>`).join('')}</select></label>
          <label class="full">제목<input class="input" id="neTitle" placeholder="예: 리치맨 컬렉터스 2호 본편 공개"></label>
          <label class="full">메모<input class="input" id="neNote" placeholder="선택 · 예: 이사님 컨펌 후 확정"></label>
        </div>
        <div class="m-foot"><button class="btn primary" data-act="save-event">일정 등록</button><button class="btn" data-act="close-modal">취소</button></div>
      </div></div>`;
  }
  function saveNewEvent() {
    const date = $('#neDate').value, title = ($('#neTitle').value || '').trim();
    if (!date || !title) { toast('날짜와 제목을 입력해 주세요'); return; }
    const ev = { id: genId('e'), date: date, time: $('#neTime').value || '', channel: $('#neChannel').value, title: title, note: ($('#neNote').value || '').trim() };
    state.events.push(ev); saveLocal(); fbSet('events/' + ev.id, ev);
    const d = new Date(date + 'T00:00:00');
    ui.cal.y = d.getFullYear(); ui.cal.m = d.getMonth(); ui.cal.sel = date;
    closeModal(); toast('일정이 등록됐어요'); render();
  }

  function newResModal() {
    $('#modalRoot').innerHTML = `<div class="mb" data-act="close-modal-bg">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="m-head"><span class="m-eyebrow">자료실 · 링크 추가</span><button class="icon-btn sm" data-act="close-modal" aria-label="닫기">✕</button></div>
        <h3>자료 링크 등록</h3>
        <div class="form-grid">
          <label class="full">제목<input class="input" id="nrTitle" placeholder="예: 리치맨 포켓몬 6호 대본 (Docs)"></label>
          <label class="full">링크 주소 (https://…)<input class="input" id="nrUrl" placeholder="https://"></label>
          <label>분류<select id="nrCat">${RES_CATS.map((c) => `<option value="${c.id}">${esc(c.icon)} ${esc(c.name)}</option>`).join('')}</select></label>
          <label>메모<input class="input" id="nrDesc" placeholder="선택 · 한 줄 설명"></label>
        </div>
        <div class="m-foot"><button class="btn primary" data-act="save-res">등록하기</button><button class="btn" data-act="close-modal">취소</button></div>
      </div></div>`;
  }
  function saveNewRes() {
    const title = ($('#nrTitle').value || '').trim();
    let url = ($('#nrUrl').value || '').trim();
    if (!title || !url) { toast('제목과 링크 주소를 입력해 주세요'); return; }
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
    const r = { id: genId('cr'), cat: $('#nrCat').value, title: title, desc: ($('#nrDesc').value || '').trim(), url: url };
    state.customResources.push(r); saveLocal(); fbSet('customResources/' + r.id, r);
    closeModal(); toast('자료가 등록됐어요'); render();
  }

  /* ───────────────────────── 15. 상태 변경 동작 ───────────────────────── */
  function advanceStatus(id) {
    const p = state.posts.find((x) => x.id === id); if (!p) return;
    const next = (STATUS[p.status] || {}).next || '진행';
    p.status = next;
    saveLocal(); fbSet('posts/' + p.id, p); toast(`상태 → ${next}`); render(true);
  }
  function setStatus(id, v) {
    const p = state.posts.find((x) => x.id === id); if (!p) return;
    p.status = v; saveLocal(); fbSet('posts/' + p.id, p); toast(`상태 → ${v}`); render(true); openPostModal(id);
  }
  function postAsText(p) {
    return `[리치맨 컴퍼니 · ${chInfo(p.channel).name}] ${p.title}\n· 구분: ${p.kind} / 상태: ${p.status} / 작성: ${p.author}${p.needs ? ' / ' + (p.needs === '대표님' ? '대표님 컨펌' : '이사님 컨펌') : ''}\n\n${p.body}`;
  }

  /* ───────────────────────── 16. 이벤트 위임 ───────────────────────── */
  document.addEventListener('click', (e) => {
    // 검색 드롭다운 바깥 클릭 시 닫기
    if (!e.target.closest('.searchbox')) closeSearch();
    const t = e.target.closest('[data-act]');
    if (!t) return;
    const act = t.dataset.act;
    const id = t.dataset.id;

    switch (act) {
      case 'theme': toggleTheme(); break;
      case 'lock':
        try { localStorage.removeItem(LSK.unlocked); } catch (err) {}
        try { sessionStorage.removeItem(LSK.unlocked); } catch (err) {}
        showLock(); break;
      case 'tab': {
        const st = t.dataset.status;
        switchTab(t.dataset.tab, { status: st, rescat: t.dataset.rescat });
        closeSearch(); break;
      }
      case 'go-floor': openFloor(t.dataset.floor, true); closeSearch(); break;
      case 'go-channel': {
        const ch = chInfo(id);
        closeSearch();
        openFloor(t.dataset.floor || ch.floor, true);
        break;
      }
      case 'floor':
        ui.floorOpen[t.dataset.floor] = !ui.floorOpen[t.dataset.floor];
        render();
        setTimeout(() => { const el = document.getElementById('floor-' + t.dataset.floor); if (el) el.scrollIntoView({ block: 'nearest' }); }, 0);
        break;
      case 'board-floor':
        ui.board = { status: '', author: '', channel: '', floor: t.dataset.floor };
        switchTab('board'); break;
      case 'open-post': closeSearch(); openPostModal(id); break;
      case 'new-post': newPostModal(); break;
      case 'save-post': saveNewPost(); break;
      case 'close-modal': closeModal(); break;
      case 'close-modal-bg': if (e.target === t) closeModal(); break;
      case 'advance': advanceStatus(id); break;
      case 'set-status': setStatus(id, t.dataset.v); break;
      case 'pin-post': {
        const p = state.posts.find((x) => x.id === id); if (!p) return;
        p.pinned = !p.pinned; saveLocal(); fbSet('posts/' + p.id, p); render(true); openPostModal(id); toast(p.pinned ? '상단 고정' : '고정 해제'); break;
      }
      case 'del-post': {
        const p = state.posts.find((x) => x.id === id); if (!p) return;
        if (!window.confirm(`"${p.title}" 게시물을 삭제할까요?`)) return;
        state.posts = state.posts.filter((x) => x.id !== id); saveLocal(); fbRemove('posts/' + id); closeModal(); toast('삭제됐어요'); render(); break;
      }
      case 'add-comment': {
        const p = state.posts.find((x) => x.id === id); if (!p) return;
        const inp = $('#commentInput'); const txt = (inp && inp.value || '').trim();
        if (!txt) { toast('댓글 내용을 입력해 주세요'); return; }
        const author = ($('#commentAuthor') || {}).value || '김비서';
        p.comments = p.comments || []; p.comments.push({ id: genId('c'), author: author, text: txt, at: new Date().toISOString() });
        saveLocal(); fbSet('posts/' + p.id, p); openPostModal(id); toast('댓글 등록'); break;
      }
      case 'copy-post': {
        const p = state.posts.find((x) => x.id === id); if (p) copyText(postAsText(p), '게시물 텍스트를 복사했어요'); break;
      }
      case 'f-status': ui.board.status = t.dataset.v; render(true); break;
      case 'f-author': ui.board.author = t.dataset.v; render(true); break;
      case 'f-clear': ui.board = { status: '', author: '', channel: '', floor: '' }; render(true); break;
      case 'cal-prev': ui.cal.m--; if (ui.cal.m < 0) { ui.cal.m = 11; ui.cal.y--; } render(true); break;
      case 'cal-next': ui.cal.m++; if (ui.cal.m > 11) { ui.cal.m = 0; ui.cal.y++; } render(true); break;
      case 'cal-today': { const n = new Date(); ui.cal.y = n.getFullYear(); ui.cal.m = n.getMonth(); ui.cal.sel = isoDate(n); render(true); break; }
      case 'cal-day': ui.cal.sel = t.dataset.date; render(true); break;
      case 'new-event': newEventModal(); break;
      case 'save-event': saveNewEvent(); break;
      case 'del-event': {
        const ev = state.events.find((x) => x.id === id); if (!ev) return;
        if (!window.confirm(`"${ev.title}" 일정을 삭제할까요?`)) return;
        state.events = state.events.filter((x) => x.id !== id); saveLocal(); fbRemove('events/' + id); toast('일정 삭제'); render(); break;
      }
      case 'gate': {
        const cur = qcState.gates[id] || '';
        qcState.gates[id] = cur === '' ? 'pass' : cur === 'pass' ? 'fail' : '';
        saveQC(); render(true); break;
      }
      case 'gate-all-pass': GATES.forEach((g) => { qcState.gates[g.id] = 'pass'; }); saveQC(); render(true); break;
      case 'gate-reset': qcState.gates = {}; saveQC(); render(true); break;
      case 'copy-stamp': copyText(stampText(), '검수 도장을 복사했어요'); break;
      case 'copy-aud': copyText(audText(), '시사회 보고 카드를 복사했어요'); break;
      case 'f-rescat': ui.res.cat = t.dataset.v; render(true); break;
      case 'copy-path': {
        const r = allResources().find((x) => x.id === id); if (r) copyText(r.path || r.url || '', '경로를 복사했어요'); break;
      }
      case 'new-res': newResModal(); break;
      case 'save-res': saveNewRes(); break;
      case 'del-res': {
        const r = state.customResources.find((x) => x.id === id); if (!r) return;
        if (!window.confirm(`"${r.title}" 링크를 삭제할까요?`)) return;
        state.customResources = state.customResources.filter((x) => x.id !== id); saveLocal(); fbRemove('customResources/' + id); toast('삭제됐어요'); render(); break;
      }
      case 'fb-google-signin':
        fbGoogleSignIn(); break;
      case 'goto-res':
        ui.res.cat = t.dataset.cat || ''; switchTab('resources'); closeSearch(); break;
      case 'goto-gate':
        switchTab('qc'); closeSearch();
        setTimeout(() => { if (id && id !== 'aud') { const el = Array.from(document.querySelectorAll('.gate')).find((g) => g.querySelector('.gid') && g.querySelector('.gid').textContent === id); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' }); } }, 40);
        break;
      case 'goto-event': {
        const d = new Date(id + 'T00:00:00'); ui.cal.y = d.getFullYear(); ui.cal.m = d.getMonth(); ui.cal.sel = id; switchTab('calendar'); closeSearch(); break;
      }
      case 'chat-actor':
        if (CHAT_ACTORS.some((a) => a.name === t.dataset.v)) {
          ui.chat.actor = t.dataset.v;
          try { localStorage.setItem(LSK.chatAuthor, ui.chat.actor); } catch (err) {}
          render(true);
        }
        break;
      case 'chat-mention': {
        const inp = $('#chatInput');
        const cur = (inp ? inp.value : '') || ui.chat.draft || '';
        const val = t.dataset.v || '';
        ui.chat.draft = cur + (cur && !/\s$/.test(cur) ? ' ' : '') + val + ' ';
        if (inp) { inp.value = ui.chat.draft; inp.focus(); try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch (err) {} }
        break;
      }
      case 'chat-send': sendChat(); break;
      case 'chat-status': {
        const m = (state.chat || []).find((x) => x.id === id); if (!m) return;
        const nx = (CHAT_STATUS[m.status] || CHAT_STATUS['대기']).next;
        m.status = nx; saveLocal(); fbSet('chat/messages/' + m.id, m); toast('상태 → ' + nx); render(true); break;
      }
      case 'chat-copy': {
        const m = (state.chat || []).find((x) => x.id === id); if (m) copyText(`[${m.author}] ${m.text}`, '메시지를 복사했어요'); break;
      }
      case 'chat-del': {
        const m = (state.chat || []).find((x) => x.id === id); if (!m) return;
        if (!window.confirm('이 메시지를 삭제할까요?' + (m.text ? '\n\n' + String(m.text).slice(0, 80) : ''))) return;
        state.chat = state.chat.filter((x) => x.id !== id); saveLocal(); fbRemove('chat/messages/' + id); toast('삭제됐어요'); render(true); break;
      }
      case 'chat-clear': {
        if (!(state.chat || []).length) return;
        if (!window.confirm(`회의방 메시지 ${state.chat.length}개를 모두 지울까요? 되돌릴 수 없습니다.`)) return;
        state.chat = []; saveLocal(); fbRemove('chat/messages'); toast('모두 지웠어요'); render(true); break;
      }
      case 'team6-copy': copyText(t.dataset.copy || '', t.dataset.msg || '경로를 복사했어요'); break;
      case 'team7-copy': copyText(t.dataset.copy || '', t.dataset.msg || '복사했어요'); break;
      case 'team8-copy': copyText(t.dataset.copy || '', t.dataset.msg || '복사했어요'); break;
      default: break;
    }
  });

  document.addEventListener('input', (e) => {
    const el = e.target.closest('[data-qc]');
    if (el) {
      const k = el.dataset.qc;
      if (k === 'will') qcState.will = Math.max(0, Math.min(24, parseInt(el.value, 10) || 0));
      else if (k === 'fun' || k === 'use') { let n = parseFloat(el.value); if (isNaN(n)) n = 0; qcState[k] = Math.max(0, Math.min(10, n)); }
      else qcState[k] = el.value;
      saveQC(); updateQCOutputs();
      return;
    }
    if (e.target.id === 'chatInput') { ui.chat.draft = e.target.value; return; }
    if (e.target.id === 'globalSearch') renderSearchDropdown();
  });

  document.addEventListener('keydown', (e) => {
    if (e.target && e.target.id === 'chatInput' && e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229) { e.preventDefault(); sendChat(); return; }
    if (e.key === 'Escape') { closeSearch(); if ($('#modalRoot').innerHTML) closeModal(); return; }
    if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement || {}).tagName || '')) {
      if (isUnlocked()) { e.preventDefault(); const s = $('#globalSearch'); if (s) s.focus(); }
    }
  });

  document.addEventListener('focusin', (e) => { if (e.target && e.target.id === 'globalSearch' && e.target.value.trim()) renderSearchDropdown(); });

  /* ───────────────────────── 17. 잠금 폼 ───────────────────────── */
  function syncSearchPlaceholder() {
    const s = $('#globalSearch'); if (!s) return;
    s.placeholder = window.innerWidth <= 380 ? '게시물·채널·자료실'
      : window.innerWidth <= 560 ? '게시물·채널·자료실 검색'
      : '게시물 · 채널 · 자료실 · QC · 일정 통합 검색';
  }

  function bindLock() {
    $('#lockLogo').innerHTML = logoSvg('lock');
    $('#mbrandMark').innerHTML = logoSvg('mobile');
    setupLockHint();
    $('#lockForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const input = $('#lockInput').value;
      const ok = await verifyPassword(input);
      if (ok) {
        try { localStorage.setItem(LSK.unlocked, unlockToken()); } catch (e) {}
        $('#lockErr').textContent = '';
        showApp();
      } else {
        $('#lockErr').textContent = '비밀번호가 맞지 않습니다. 다시 입력해 주세요.';
        const card = $('#lockCard');
        card.classList.remove('shake'); void card.offsetWidth; card.classList.add('shake');
        $('#lockInput').select();
      }
    });
  }

  /* ───────────────────────── 18. 시작 ───────────────────────── */
  function init() {
    let theme = 'dark';
    try { theme = localStorage.getItem(LSK.theme) || 'dark'; } catch (e) {}
    applyTheme(theme);
    bindLock();
    injectTeam6Style();
    injectTeam7Style();
    injectTeam8Style();
    syncSearchPlaceholder();
    window.addEventListener('resize', syncSearchPlaceholder);
    loadLocal();
    loadQC();
    try { const ca = localStorage.getItem(LSK.chatAuthor); if (ca && CHAT_ACTORS.some((a) => a.name === ca)) ui.chat.actor = ca; } catch (e) {}
    // 첫 진입 기본 날짜 = 오늘
    const now = new Date();
    ui.cal.y = now.getFullYear(); ui.cal.m = now.getMonth(); ui.cal.sel = isoDate(now);
    // 2026-12 처럼 데이터 기준월과 오늘이 다르면 오늘 기준으로 표시되므로 OK
    if (isUnlocked()) showApp();
    initFirebase();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
