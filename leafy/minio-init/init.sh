#!/bin/sh
# 앱 전용 MinIO 계정 초기화. compose 의 minio-init(1회 실행)이 root 계정으로 실행한다.
#
#   1. 버킷이 없을 때만 버킷을 만들고 익명 읽기(GetObject) 정책을 건다.
#      이미 있는 버킷의 정책은 건드리지 않는다. AIOps Remediation 의 RESTRICT_BUCKET 이
#      익명 정책을 걷어 낸 상태를 재배포가 되돌리지 않게 하기 위해서다.
#   2. 앱 정책(leafy-app-rw: 이 버킷의 목록·읽기·쓰기만)과 non-root 사용자(MINIO_APP_USER)를 만든다.
#   3. 그 사용자 아래 서비스 계정(STORAGE_ACCESS_KEY)을 만든다. 백엔드는 이 키만 쓴다.
#      이미 있으면 부모 사용자만 확인하고 상태(on/off)는 건드리지 않는다(Remediation DISABLE_KEY 보존).
#
# 비밀값은 출력하지 않는다. 여러 번 실행해도 결과가 같다.
# MinIO 이미지에는 sed·grep 이 없어 셸 내장 기능과 coreutils 만 쓴다.
set -eu

: "${MINIO_ROOT_USER:?MINIO_ROOT_USER 필요}"
: "${MINIO_ROOT_PASSWORD:?MINIO_ROOT_PASSWORD 필요}"
: "${MINIO_APP_USER:?MINIO_APP_USER 필요}"
: "${MINIO_APP_USER_PASSWORD:?MINIO_APP_USER_PASSWORD 필요}"
: "${STORAGE_ACCESS_KEY:?STORAGE_ACCESS_KEY 필요}"
: "${STORAGE_SECRET_KEY:?STORAGE_SECRET_KEY 필요}"
BUCKET="${STORAGE_BUCKET:-leafy}"
ENDPOINT="${MINIO_ENDPOINT:-http://minio:9000}"
POLICY=leafy-app-rw
export MC_CONFIG_DIR=/tmp/.mc

fail() { echo "minio-init: $*" >&2; exit 1; }

case "$STORAGE_ACCESS_KEY" in "$MINIO_ROOT_USER") fail "STORAGE_ACCESS_KEY 가 root 계정과 같다. 앱 전용 서비스 계정 키를 따로 만든다";; esac
case "$MINIO_APP_USER" in "$MINIO_ROOT_USER"|root|admin|minioadmin) fail "MINIO_APP_USER 는 root·관리자 이름을 쓸 수 없다";; esac
case "$STORAGE_ACCESS_KEY" in "$MINIO_APP_USER") fail "STORAGE_ACCESS_KEY 는 MINIO_APP_USER 와 달라야 한다(서비스 계정 키)";; esac
case "$BUCKET" in *[!a-z0-9.-]*) fail "STORAGE_BUCKET 형식 오류";; esac

mc alias set leafy "$ENDPOINT" "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null

# 1. 버킷
if mc ls "leafy/$BUCKET" >/dev/null 2>&1; then
    echo "minio-init: 버킷 $BUCKET 있음 - 익명 정책은 그대로 둔다" >&2
else
    mc mb "leafy/$BUCKET" >/dev/null
    # 앱이 예전에 기동 때 걸던 정책과 같다: 익명은 객체 읽기(GetObject)만, 목록·쓰기는 없음.
    printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}\n' \
        "$BUCKET" > /tmp/anonymous.json
    mc anonymous set-json /tmp/anonymous.json "leafy/$BUCKET" >/dev/null
    echo "minio-init: 버킷 $BUCKET 생성, 익명 읽기(GetObject) 정책 적용" >&2
fi

# 2. 앱 정책과 사용자
# 앱은 이 버킷의 존재 확인(ListBucket)과 객체 읽기·쓰기만 한다. 정책 변경·버킷 생성·삭제 권한은 없다.
printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:ListBucket"],"Resource":["arn:aws:s3:::%s"]},{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}]}\n' \
    "$BUCKET" "$BUCKET" > /tmp/app-policy.json
mc admin policy create leafy "$POLICY" /tmp/app-policy.json >/dev/null
mc admin user add leafy "$MINIO_APP_USER" "$MINIO_APP_USER_PASSWORD" >/dev/null
info=$(mc admin user info leafy "$MINIO_APP_USER" --json)
case "$info" in
    *"\"policyName\":\"$POLICY\""*|*"\"policyName\":\"$POLICY,"*|*",$POLICY\""*|*",$POLICY,"*) ;;
    *) mc admin policy attach leafy "$POLICY" --user "$MINIO_APP_USER" >/dev/null ;;
esac
echo "minio-init: 사용자 $MINIO_APP_USER 에 $POLICY 정책" >&2

# 3. 서비스 계정
if svcacct=$(mc admin user svcacct info leafy "$STORAGE_ACCESS_KEY" --json 2>/dev/null); then
    case "$svcacct" in
        *"\"parentUser\":\"$MINIO_APP_USER\""*) ;;
        *) fail "STORAGE_ACCESS_KEY 가 이미 다른 사용자의 서비스 계정이다" ;;
    esac
    case "$svcacct" in
        *'"accountStatus":"off"'*) status=off ;;
        *) status=on ;;
    esac
    echo "minio-init: 서비스 계정 있음 (상태 $status, 그대로 둔다)" >&2
else
    mc admin user svcacct add leafy "$MINIO_APP_USER" \
        --access-key "$STORAGE_ACCESS_KEY" --secret-key "$STORAGE_SECRET_KEY" >/dev/null
    echo "minio-init: 서비스 계정 생성" >&2
fi
rm -f /tmp/app-policy.json /tmp/anonymous.json
echo "minio-init: 완료" >&2
