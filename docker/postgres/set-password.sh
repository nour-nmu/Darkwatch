#!/bin/sh
# Give the database user the password from .env. PostgreSQL reads POSTGRES_PASSWORD only when it
# creates its volume, so a volume from an earlier installation still has the old password.
# Works without the old one because connections inside this container are trusted.
printf '%s\n' "ALTER USER :\"user\" PASSWORD :'password';" |
  psql --quiet --set ON_ERROR_STOP=1 --set user="$POSTGRES_USER" --set password="$POSTGRES_PASSWORD" \
    --username "$POSTGRES_USER" --dbname "$POSTGRES_DB"
