from charm.toolbox.pairinggroup import PairingGroup, GT
from ABE.abgw17cp import ABGW17CPABE
from ABE.bsw07cp import BSW07CPABE
from ABE.fabeo22cp import FABEO22CPABE
from ABE.waters11cp import Waters11CPABE
from ABE.tabe26cp import ThresholdFABEO26CPABE


def run_cpabe(abe, attr_list, policy_str, msg):
    (mpk, msk) = abe.setup()
    key = abe.keygen(mpk, msk, attr_list)
    ctxt = abe.encrypt(mpk, msg, policy_str)
    rec_msg = abe.decrypt(mpk, ctxt, key)

    if debug:
        if rec_msg == msg:
            print("Successful decryption for {}.".format(abe.name))
        else:
            print("Decryption failed for {}.".format(abe.name))


def run_threshold_cpabe(abe, attr_list, policy_str, msg, user_indices=None):
    """
    Run threshold ABE scheme test

    user_indices: specify which users participate in decryption (default first t users)
    """
    # Setup
    (pk, msk_shares) = abe.setup()

    # KeyGen: generate partial keys for all n users
    partial_keys = []
    for uid in range(1, abe.n + 1):
        pkey = abe.keygen(pk, msk_shares[uid], uid, attr_list)
        partial_keys.append(pkey)

    # Encrypt
    ctxt = abe.encrypt(pk, msg, policy_str)

    # determine which users participate in decryption
    if user_indices is None:
        # default use first t users (0, 1, ..., t-1)
        user_indices = list(range(abe.t))

    # Decrypt: threshold decryption (any t users)
    partial_decs = []
    for idx in user_indices:
        pd = abe.partial_decrypt(pk, ctxt, partial_keys[idx])
        if pd is not None:
            partial_decs.append(pd)

    # check if there are enough decryption shares
    if len(partial_decs) < abe.t:
        raise ValueError(f"Need {abe.t} users, but only {len(partial_decs)} successful partial decryptions")

    # combine decryption
    rec_msg = abe.combine(pk, ctxt, partial_decs)

    if debug:
        if rec_msg == msg:
            print("Successful threshold decryption for {}.".format(abe.name))
        else:
            print("Threshold decryption failed for {}.".format(abe.name))

    return True


def test_threshold_scenarios(pairing_group, attr_list, policy_str, msg):
    """
    Test multiple threshold configuration scenarios
    """
    n = 4  # fix 4 users

    print("\n" + "="*60)
    print("Testing Threshold FABEO with n=4 users, varying threshold t")
    print("="*60)

    # Scenario 1: t=1 (1-out-of-4, any single user can decrypt)
    print("\n--- Scenario 1: t=1, n=4 (1-out-of-4 threshold) ---")
    print("Any single user can decrypt")
    tfabeo_t1 = ThresholdFABEO26CPABE(pairing_group, n=n, t=1)
    # test decryption with user 1
    run_threshold_cpabe(tfabeo_t1, attr_list, policy_str, msg, user_indices=[0])
    # test decryption with user 4 (prove any user can)
    print("Testing with user 4:")
    run_threshold_cpabe(tfabeo_t1, attr_list, policy_str, msg, user_indices=[3])

    # Scenario 2: t=2 (2-out-of-4, need 2 users to jointly decrypt)
    print("\n--- Scenario 2: t=2, n=4 (2-out-of-4 threshold) ---")
    print("Need 2 users to jointly decrypt")
    tfabeo_t2 = ThresholdFABEO26CPABE(pairing_group, n=n, t=2)
    # decrypt with users 1 and 2
    print("Testing with users 1 and 2:")
    run_threshold_cpabe(tfabeo_t2, attr_list, policy_str, msg, user_indices=[0, 1])
    # decrypt with users 2 and 4 (prove any 2 can)
    print("Testing with users 2 and 4:")
    run_threshold_cpabe(tfabeo_t2, attr_list, policy_str, msg, user_indices=[1, 3])

    # Scenario 3: t=3 (3-out-of-4, need 3 users to jointly decrypt)
    print("\n--- Scenario 3: t=3, n=4 (3-out-of-4 threshold) ---")
    print("Need 3 users to jointly decrypt")
    tfabeo_t3 = ThresholdFABEO26CPABE(pairing_group, n=n, t=3)
    print("Testing with users 1 and 2 and 3:")
    run_threshold_cpabe(tfabeo_t3, attr_list, policy_str, msg, user_indices=[0, 1, 2])

    # Scenario 4: t=4 (4-out-of-4, need all users to jointly decrypt)
    print("\n--- Scenario 4: t=4, n=4 (4-out-of-4 threshold) ---")
    print("Need all 4 users to jointly decrypt")
    tfabeo_t4 = ThresholdFABEO26CPABE(pairing_group, n=n, t=4)
    run_threshold_cpabe(tfabeo_t4, attr_list, policy_str, msg, user_indices=[0, 1, 2, 3])

    # Scenario 5: test failure case (t=2 but only 1 user)
    print("\n--- Scenario 5: Testing failure case (t=2 but only 1 user) ---")
    print("This should fail - insufficient users")
    try:
        run_threshold_cpabe(tfabeo_t2, attr_list, policy_str, msg, user_indices=[0])  # only 1 user
        print("ERROR: Should have failed but succeeded!")
    except ValueError as e:
        print(f"Expected failure: {e}")

    print("\n" + "="*60)
    print("All threshold scenarios completed")
    print("="*60)


def main():
    # instantiate a bilinear pairing map
    pairing_group = PairingGroup('MNT224')

    attr_list = ['1', '2', '3']
    policy_str = '((1 and 3) and (2 OR 4))'

    # choose a random message
    msg = pairing_group.random(GT)

    print("="*60)
    print("Testing Standard CP-ABE Schemes")
    print("="*60)

    bsw07_cp = BSW07CPABE(pairing_group)
    run_cpabe(bsw07_cp, attr_list, policy_str, msg)

    waters11_cp = Waters11CPABE(pairing_group, 10)
    run_cpabe(waters11_cp, attr_list, policy_str, msg)

    abgw17_cp = ABGW17CPABE(pairing_group)
    run_cpabe(abgw17_cp, attr_list, policy_str, msg)

    fabeo22_cp = FABEO22CPABE(pairing_group)
    run_cpabe(fabeo22_cp, attr_list, policy_str, msg)

    # test multiple threshold scenarios
    test_threshold_scenarios(pairing_group, attr_list, policy_str, msg)


if __name__ == "__main__":
    debug = True
    main()