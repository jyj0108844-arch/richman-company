/* ============================================================
 *  리치맨 컴퍼니 (RICHMAN COMPANY) · 7F 사옥 보드 — 설정 파일
 * ------------------------------------------------------------
 *  - 비밀번호/API 키 등 민감한 값은 이 파일에 직접 적어 두지 말고
 *    배포 시 담당자가 직접 입력합니다. (지금은 비어 있는 플레이스홀더)
 *  - passwordHash 가 비어 있으면 "로컬 프로토타입(데모) 모드"로 동작하며
 *    아래 demoPassword 로만 열립니다. → 배포 전 반드시 비밀번호 해시를 넣으세요.
 *  - firebase 가 null 이면 이 브라우저(localStorage)에만 저장됩니다.
 *    firebase 값을 넣으면 Firebase Realtime Database 와 실시간 동기화됩니다.
 * ============================================================ */
window.RC_CONFIG = {
  siteName: '리치맨 컴퍼니',
  siteSub: 'RICHMAN COMPANY',
  version: '0.1.0-prototype',

  /* 잠금 비밀번호 (SHA-256 해시, 소문자 64자리)
   * 배포 전 `python3 tools/set_password.py` 로 만든 값을 붙여넣기 */
  passwordHash: '83e35ecb553ab49c80d163541253ca5161b6d6e6ebbbac2e77a72a6e90da15d6',

  /* 프로토타입 데모 비밀번호 — passwordHash 가 비어 있을 때만 사용됩니다. */
  demoPassword: '',

  /* Firebase 웹 설정 (배포 시 새 프로젝트의 값으로 채우기)
   * 예시:
   * firebase: {
   *   apiKey: '<FIREBASE_API_KEY>',
   *   authDomain: '<project>.firebaseapp.com',
   *   databaseURL: 'https://<project>-default-rtdb.asia-southeast1.firebasedatabase.app',
   *   projectId: '<project>'
   * },
   */
  firebase: {
    apiKey: 'AIzaSyCgRtbhNcS8QNs1ecJ1NoRkOAPpStvd0jo',
    authDomain: 'richman-company-board.firebaseapp.com',
    databaseURL: 'https://richman-company-board-default-rtdb.asia-southeast1.firebasedatabase.app',
    projectId: 'richman-company-board'
  },

  /* Realtime Database 안에서 이 보드가 쓰는 최상위 노드 */
  dbRoot: 'richman_company_v1',

  /* Firebase Auth — 2027-01-01 대표님 승인 보안 전환 준비 (본인 Google 계정 전용 · 익명 차단)
   *  · mode: 'anonymous' (현재 기본값 — 기존처럼 익명 로그인으로 실시간 동기화)
   *          'google'    (콘솔 준비 완료 후 전환 — Google 로그인 + 허용 이메일만 통과, 익명 로그인 호출 안 함)
   *  · 전환 순서: ① Authentication > Google 사용 설정 → ② Realtime Database richman_company_v1 규칙을
   *    이메일 화이트리스트로 교체 → ③ 이 값만 'google' 로 바꿔 재발포
   *  · allowedEmailSha256 = 허용할 Google 계정 이메일(소문자)의 SHA-256 hex — 이메일 원문을 공개 파일에 쓰지 않기 위함 */
  auth: {
    mode: 'anonymous',
    allowedEmailSha256: 'b247735c503c33787c198e3eefb93eee0a93332942c11536181e0efac6bff98d'
  },

  /* GitHub Pages 등에 올린 뒤 true 로 바꾸면 자료실의 문서가 docs/ 링크로 열립니다. */
  deployed: false
};
