"""Fills a real Psono installation with random people, groups, shares and records, lets
scripts/psono-access.sql read the rights, and asks the server about each record.

Run it only inside a Psono test installation. It takes back what it writes:
    python3 manage.py shell -c "exec(open('/tmp/psono-access.py').read())"
"""
import json
import random
import uuid
from datetime import timedelta

from django.db import connection, transaction
from django.utils import timezone

from restapi.models import (
    Data_Store,
    Group,
    Group_Share_Right,
    Secret,
    Secret_Link,
    Share,
    Share_Tree,
    User,
    User_Group_Membership,
    User_Share_Right,
)
from restapi.utils import user_has_rights_on_secret

NOW = timezone.now()
pick = random.Random(20261227)


def random_right():
    return dict(zip(("read", "write", "grant"), (pick.random() < 0.6 for _ in range(3))))


def expiry():
    days = pick.choice([None, None, None, -1, 3650])
    return days and NOW + timedelta(days=days)


def accepted():
    return pick.choice([True, True, True, False, None])


def fill():
    people = [
        User.objects.create(
            username=f"person{index}@example.test", email="", email_bcrypt="", authkey="",
            public_key="", private_key="", private_key_nonce=str(index), secret_key="",
            secret_key_nonce=str(index), user_sauce=str(index), is_email_active=True,
            is_active=index != 7,
        )
        for index in range(8)
    ]
    stores = [
        Data_Store.objects.create(
            user=person, type="password-store", description="default", data=b"",
            data_nonce=person.username, secret_key="", secret_key_nonce=person.username)
        for person in people
    ]
    groups = [Group.objects.create(name=f"group{index}", public_key="") for index in range(4)]
    for group in groups:
        for person in people:
            if pick.random() < 0.4:
                User_Group_Membership.objects.create(user=person, group=group, accepted=accepted())
    shares, paths = [], []
    for _ in range(25):
        share = Share.objects.create(data=b"", data_nonce="")
        shares.append(share)
        for _ in range(pick.choice([1, 1, 2])):
            above = pick.choice(paths) if paths and pick.random() < 0.7 else ()
            path = (*above, share)
            if path in paths:
                continue
            paths.append(path)
            Share_Tree.objects.create(
                share=share, path=".".join(one.id.hex for one in path),
                parent_share=path[-2] if above else None)
        for person in people:
            if pick.random() < 0.12:
                User_Share_Right.objects.create(
                    user=person, share=share, key="", key_nonce="", accepted=accepted(),
                    expiration_date=expiry(), **random_right())
        for group in groups:
            if pick.random() < 0.12:
                Group_Share_Right.objects.create(
                    group=group, share=share, key="", key_nonce="", expiration_date=expiry(),
                    **random_right())
    records = []
    for _ in range(60):
        record = Secret.objects.create(data=b"", data_nonce=str(uuid.uuid4()), type="note")
        records.append(record)
        for _ in range(pick.choice([1, 1, 1, 2])):
            place = {"parent_datastore": pick.choice(stores)}
            if pick.random() < 0.8:
                place = {"parent_share": pick.choice(shares)}
            Secret_Link.objects.create(secret=record, link_id=uuid.uuid4(), **place)
    return people, records


with transaction.atomic():
    # Only the invented people belong in the file.
    User.objects.all().delete()
    people, records = fill()
    with connection.cursor() as cursor:
        query = open("/tmp/psono-access.sql").read()
        cursor.execute(query.split("READ ONLY;")[1].split("ROLLBACK;")[0])
        access = cursor.fetchone()[0]
    answers = {
        str(record.id): [
            [
                bool(person.is_active and user_has_rights_on_secret(person.id, record.id, **asked))
                for asked in ({"read": True}, {"write": True})
            ]
            for person in people
        ]
        for record in records
    }
    print("RESULT" + json.dumps({"access": access, "answers": answers}, separators=(",", ":")))
    transaction.set_rollback(True)
