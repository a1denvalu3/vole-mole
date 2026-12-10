use super::*;
use sha2::{Digest, Sha256};

// cashubtc/nuts#501, tests/501-tests.md, "Full Hybrid Roundtrip".
fn bytes<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

const KEYSET: &str = "039fc1ebd5fefb46373a175112d48b6493d4427dc7e4546d0ae6722db88781d87a";
const SEED: &SecretKeySeed = b"Cashu_NUT501_UOV_R3_TestSeed_v1!";

fn issue<'a>(sk: &SecretKey, pk: &'a PublicKey, amount: u64, x: &str, r: &str) -> NoteWitness<'a> {
    let public = NotePublic {
        key: pk,
        keyset_id: bytes(KEYSET),
        amount,
        secret: bytes(x),
    };
    let blinding = bytes(r);
    let b = blind(&public.secret, &blinding).unwrap();
    let blind_signature = sk.sign(&public.keyset_id, amount, &b).unwrap();
    assert!(pk
        .verify_issuance(&public.keyset_id, amount, &b, &blind_signature)
        .unwrap());
    NoteWitness {
        public,
        blinding,
        blind_signature,
    }
}

#[test]
fn nut_501_vectors() -> Result<(), Error> {
    let sk = SecretKey::from_seed(SEED)?;
    let pk_bytes = sk.public_key_bytes()?;
    assert_eq!(
        hex::encode(Sha256::digest(&pk_bytes)),
        "cf66f49f1d9d2a3ed1218a0925ae568e11cb4cc1004f5140cbf9d722e2855e2c"
    );
    let pk = PublicKey::from_bytes(&pk_bytes)?;
    let notes = [
        issue(
            &sk,
            &pk,
            8,
            "0220f957444d1cd1b349f291883300b2559a9154c4e1f04ff642fb7542de6d218a",
            "ee9ff40ac2a5499f1b9e7dd9b5a4f9bfe1487e85e08664626c79ee3adf438fc4",
        ),
        issue(
            &sk,
            &pk,
            4,
            "035a9b23c7571b24f00adb52c51b4a1bb783e9e23637cd6039e1452eaddae8b5cb",
            "82e018ada9e4a003ea153cbc7e03671b31f30286e09caa2db64fec28b7173c50",
        ),
    ];
    let public = [notes[0].public, notes[1].public];
    let b = blind(&public[0].secret, &notes[0].blinding)?;
    assert_eq!(
        b,
        bytes("6dea1d8518e6f37b32656e2cbfb788be2cf9ed85d01d4422255d353b1826ff0d")
    );
    assert_eq!(
        signing_target(&public[0].keyset_id, 8, &b)?,
        bytes(concat!(
            "0d7b889b9113b7a169f7043713a66bd1a60f4ff75289ff49918fe93326eb1ec6",
            "762b73697b42716dcbd422f451",
        ))
    );
    assert_eq!(
        notes[0].blind_signature,
        bytes(concat!(
            "b61cdeb1729da25a2403bfc9441e4b2119dbc01ef7b099409f71bcabc04a5824",
            "20d53b333d9982d27dddf3918d96084815a54de6fec1f3e0a3ec1b554c428751",
            "54450dac04beb8c900a13669427c9b6cbab74f8f702138f2ec0576a8745b3757",
            "6f06a200d29056625bc9ab2cfb6a3b4412564e8b3e524d",
        ))
    );
    assert!(!pk.verify_issuance(&public[0].keyset_id, 1, &b, &notes[0].blind_signature)?);
    let hashes = [
        "4cc6bab785e7f3ac30c97f34381f4e7219af08d3922df88a58abe57adea34b6c",
        "bb87a1145f8f14a538f76cfe6f45970277886d12ae2258aba61979ff2b80ae1e",
    ];
    let seed = bytes("000102030405060708090a0b0c0d0e0f");
    for (i, expected) in hashes.iter().enumerate() {
        let count = i + 1;
        let proof = prove_inner(&notes[..count], Some(&seed))?;
        assert_eq!(proof.len(), [9109, 15522][i]);
        assert_eq!(hex::encode(Sha256::digest(&proof)), *expected);
        assert!(verify(&public[..count], &proof)?);
    }
    let mut proof = prove(&notes)?;
    assert!(verify(&public, &proof)?);
    assert!(!verify(&[public[1], public[0]], &proof)?);
    assert!(!verify(&public, &proof[1..])?);
    proof[0] ^= 1;
    assert!(!verify(&public, &proof)?);
    Ok(())
}

#[test]
fn batch_limits_and_invalid_inputs() -> Result<(), Error> {
    assert!(matches!(
        PublicKey::from_bytes(&[0; 31]),
        Err(Error::PublicKeyLength(31))
    ));
    assert_eq!(prove(&[]), Err(Error::BatchSize(0)));
    assert_eq!(verify(&[], &[]), Err(Error::BatchSize(0)));
    let mints = [SecretKey::from_seed(SEED)?, SecretKey::from_seed(&[7; 32])?];
    let keys = [
        PublicKey::from_bytes(&mints[0].public_key_bytes()?)?,
        PublicKey::from_bytes(&mints[1].public_key_bytes()?)?,
    ];
    let mut notes: Vec<_> = (0..=MAX_BATCH_NOTES)
        .map(|i| {
            let index = i % keys.len();
            let mut keyset_id = bytes(KEYSET);
            keyset_id[1] ^= index as u8;
            let public = NotePublic {
                key: &keys[index],
                keyset_id,
                amount: 1u64 << i,
                secret: [i as u8; 33],
            };
            let blinding = [i as u8; 32];
            let blind_signature = mints[index].sign(
                &public.keyset_id,
                public.amount,
                &blind(&public.secret, &blinding)?,
            )?;
            Ok(NoteWitness {
                public,
                blinding,
                blind_signature,
            })
        })
        .collect::<Result<_, Error>>()?;
    let public: Vec<_> = notes.iter().map(|n| n.public).collect();
    assert_eq!(prove(&notes), Err(Error::BatchSize(MAX_BATCH_NOTES + 1)));
    assert_eq!(
        verify(&public, &[]),
        Err(Error::BatchSize(MAX_BATCH_NOTES + 1))
    );
    let proof = prove(&notes[..MAX_BATCH_NOTES])?;
    assert_eq!(proof.len(), 105_304);
    assert!(verify(&public[..MAX_BATCH_NOTES], &proof)?);
    notes[0].blind_signature[0] ^= 1;
    assert_eq!(prove(&notes[..1]), Err(Error::NativeFailure));
    Ok(())
}
