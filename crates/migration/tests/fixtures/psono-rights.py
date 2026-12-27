"""Asks a real Psono server for the rights in random situations, for psono_rights.rs.

Run it only inside a Psono test installation, because it writes into the database:
    python3 manage.py shell -c "COUNT=60; exec(open('/tmp/psono-rights.py').read())"
"""
import json
import random
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from restapi.models import (
    Group,
    Group_Share_Right,
    Share,
    Share_Tree,
    User,
    User_Group_Membership,
    User_Share_Right,
)
from restapi.utils import calculate_user_rights_on_share

NOW = timezone.now()
pick = random.Random(20261227)
people = list(User.objects.order_by("username")[:2])


def situation():
    shares = [Share.objects.create(data=b"", data_nonce="") for _ in range(5)]
    groups = [Group.objects.create(name="g", public_key="") for _ in range(3)]
    number = {share.id: index for index, share in enumerate(shares)}
    paths = set()
    # A share can be in several places, below different ones.
    for index in range(len(shares)):
        for _ in range(pick.choice([1, 1, 2])):
            above = [path for path in paths if index not in path]
            paths.add((pick.choice(above) if above and pick.random() < 0.8 else ()) + (index,))
    for path in sorted(paths):
        Share_Tree.objects.create(
            share=shares[path[-1]],
            path=".".join(shares[one].id.hex for one in path),
            parent_share=shares[path[-2]] if len(path) > 1 else None,
        )
    rights, members = [], []

    def random_right():
        return dict(zip(("read", "write", "grant"), (pick.random() < 0.6 for _ in range(3))))

    def expiry():
        return pick.choice([None, None, None, -1, 1])

    for share in shares:
        for who, person in enumerate(people):
            if pick.random() < 0.25:
                right, days = random_right(), expiry()
                accepted = pick.choice([True, True, True, False, None])
                User_Share_Right.objects.create(
                    user=person, share=share, key="", key_nonce="", accepted=accepted,
                    expiration_date=days and NOW + timedelta(days=days), **right)
                rights.append([number[share.id], "user", who, *right.values(), accepted is True, days])
        for which, group in enumerate(groups):
            if pick.random() < 0.25:
                right, days = random_right(), expiry()
                Group_Share_Right.objects.create(
                    group=group, share=share, key="", key_nonce="",
                    expiration_date=days and NOW + timedelta(days=days), **right)
                rights.append([number[share.id], "group", which, *right.values(), True, days])
    for which, group in enumerate(groups):
        for who, person in enumerate(people):
            if pick.random() < 0.6:
                accepted = pick.choice([True, True, True, False, None])
                User_Group_Membership.objects.create(user=person, group=group, accepted=accepted)
                members.append([who, which, accepted is True])
    answers = [
        [list(calculate_user_rights_on_share(str(person.id), str(share.id)).values()) for share in shares]
        for person in people
    ]
    return {"rights": rights, "members": members, "paths": sorted(paths), "answers": answers}


for _ in range(COUNT):  # noqa: F821
    with transaction.atomic():
        print("RESULT" + json.dumps(situation(), separators=(",", ":")))
        transaction.set_rollback(True)
