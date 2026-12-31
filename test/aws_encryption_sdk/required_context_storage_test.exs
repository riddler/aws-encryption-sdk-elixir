defmodule AwsEncryptionSdk.RequiredContextStorageTest do
  @moduledoc """
  Where required encryption context keys travel, and that every message
  written before 1.1.0 still decrypts.

  A message written with required encryption context keys stores none of
  them in its header; they are authenticated as the tail of the
  header-authentication AAD and bound into the encrypted data keys. Messages
  written by 1.0.x stored them as well, and the committed fixtures under
  `test/fixtures/pre_1_1_messages/` (see its README) pin that they still
  decrypt. The fixtures under `test/fixtures/conforming_messages/` were
  written by another SDK that follows the specification.

  Each test that guards a mutation names it in a "Sabotage" comment.
  """

  use ExUnit.Case, async: true

  alias AwsEncryptionSdk.AlgorithmSuite
  alias AwsEncryptionSdk.Cache.LocalCache
  alias AwsEncryptionSdk.Client
  alias AwsEncryptionSdk.Cmm.{Caching, Default, RequiredEncryptionContext}
  alias AwsEncryptionSdk.Crypto.{HeaderAuth, HKDF}
  alias AwsEncryptionSdk.Decrypt
  alias AwsEncryptionSdk.Format.Header
  alias AwsEncryptionSdk.Keyring.{Multi, RawAes, RawRsa}
  alias AwsEncryptionSdk.Materials.DecryptionMaterials
  alias AwsEncryptionSdk.Stream

  # The 2048-bit test key logs the weak-option warnings.
  @moduletag :capture_log

  @pre_fix_dir Path.expand("../fixtures/pre_1_1_messages", __DIR__)
  @conforming_dir Path.expand("../fixtures/conforming_messages", __DIR__)

  # The fixtures' test key is derived from a public label (see the READMEs);
  # it protects nothing.
  @fixture_key :crypto.hash(:sha256, "aws-encryption-sdk-elixir pre-1.1 fixture test key")
  @fixture_plaintext "fixture plaintext"
  @required ["required-a", "required-b"]
  @context %{"required-a" => "value-a", "required-b" => "value-b", "stored-a" => "value-s"}
  @public_key "aws-crypto-public-key"

  setup do
    {:ok, keyring} = RawAes.new("fixture-ns", "fixture-wrapping-key", @fixture_key, :aes_256_gcm)
    {:ok, keyring: keyring}
  end

  defp fixture(dir, name), do: File.read!(Path.join(dir, name))

  defp required_client(keyring),
    do: Client.new(RequiredEncryptionContext.new_with_keyring(@required, keyring))

  defp default_client(keyring), do: Client.new(Default.new(keyring))

  defp stored_context(ciphertext) do
    {:ok, header, _rest} = Header.deserialize(ciphertext)
    header.encryption_context
  end

  defp stream_decrypt(ciphertext, client, context) do
    [ciphertext]
    |> Stream.decrypt(client, encryption_context: context)
    |> Enum.map_join(fn {plaintext, _status} -> plaintext end)
  end

  defp rsa_keyring do
    private_key = :public_key.generate_key({:rsa, 2048, 65_537})

    {:RSAPrivateKey, _version, modulus, public_exp, _d, _p, _q, _e1, _e2, _c, _other} =
      private_key

    {:ok, keyring} =
      RawRsa.new("fixture-rsa-ns", "fixture-rsa-key", {:oaep, :sha256},
        public_key: {:RSAPublicKey, modulus, public_exp},
        private_key: private_key
      )

    keyring
  end

  # Rewrites a 0x0478 message with required keys into the form versions
  # before 1.1.0 wrote: the same message id, data key, encrypted data keys
  # and body, with the required pairs stored in the header AND authenticated
  # again as the tail of the header-authentication AAD.
  defp old_form(ciphertext, keyring) do
    {:ok, header, body} = Header.deserialize(ciphertext)
    suite = header.algorithm_suite
    materials = DecryptionMaterials.new_for_decrypt(suite, @context)
    {:ok, unwrapped} = Default.call_unwrap_key(keyring, materials, header.encrypted_data_keys)

    {:ok, derived_key} =
      HKDF.derive(
        suite.kdf_hash,
        unwrapped.plaintext_data_key,
        header.message_id,
        <<suite.id::16-big>> <> "DERIVEKEY",
        div(suite.data_key_length, 8)
      )

    {:ok, tagged} =
      HeaderAuth.compute_header_auth_tag(
        %{header | encryption_context: @context},
        derived_key,
        @context,
        @required
      )

    {:ok, header_bytes} = Header.serialize(tagged)
    header_bytes <> body
  end

  defp suites do
    [
      {"0478", AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()},
      {"0578", AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key_ecdsa_p384()}
    ]
  end

  defp encrypt(client, suite, context \\ @context) do
    {:ok, result} =
      Client.encrypt(client, @fixture_plaintext,
        encryption_context: context,
        algorithm_suite: suite
      )

    result.ciphertext
  end

  defp stream_encrypt(client, suite) do
    [@fixture_plaintext]
    |> Stream.encrypt(client, encryption_context: @context, algorithm_suite: suite)
    |> Enum.join()
  end

  describe "the header a message with required keys stores" do
    # Sabotage: build_header/4 storing materials.encryption_context (the
    # whole map, as 1.0.x did) turns this test red.
    test "holds none of the required keys, buffered and streaming", %{keyring: keyring} do
      client = required_client(keyring)

      for {_name, suite} <- suites(),
          ciphertext <- [encrypt(client, suite), stream_encrypt(client, suite)] do
        stored = stored_context(ciphertext)

        refute Map.has_key?(stored, "required-a")
        refute Map.has_key?(stored, "required-b")
        assert stored["stored-a"] == "value-s"

        assert Map.keys(stored) -- [@public_key] == ["stored-a"]
      end
    end

    # Sabotage: compute_header_auth_tag/4 dropping the serialized required
    # pairs from the AAD turns this test red.
    test "authenticates them as the tail of the header-authentication AAD", %{keyring: keyring} do
      for {_name, suite} <- suites() do
        ciphertext = encrypt(required_client(keyring), suite)
        {:ok, header, _rest} = Header.deserialize(ciphertext)

        verification_key =
          case Map.fetch(header.encryption_context, @public_key) do
            {:ok, encoded} -> Base.decode64!(encoded)
            :error -> nil
          end

        materials =
          DecryptionMaterials.new_for_decrypt(
            suite,
            Map.merge(header.encryption_context, @context),
            verification_key: verification_key
          )

        {:ok, unwrapped} = RawAes.unwrap_key(keyring, materials, header.encrypted_data_keys)

        assert {:error, :header_authentication_failed} =
                 Decrypt.decrypt(ciphertext, %{unwrapped | required_encryption_context_keys: []})

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Decrypt.decrypt(ciphertext, %{
                   unwrapped
                   | required_encryption_context_keys: @required
                 })
      end
    end

    test "round-trips through the required-context CMM, buffered and streaming", %{
      keyring: keyring
    } do
      client = required_client(keyring)

      for {_name, suite} <- suites() do
        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(client, encrypt(client, suite), encryption_context: @context)

        assert stream_decrypt(stream_encrypt(client, suite), client, @context) ==
                 @fixture_plaintext
      end
    end
  end

  describe "a message written before 1.1.0 (committed fixture)" do
    test "stores the required keys in its header (the form being pinned)" do
      for {name, _suite} <- suites() do
        stored = stored_context(fixture(@pre_fix_dir, "required-context-#{name}.bin"))

        assert Map.take(stored, Map.keys(@context)) == @context
      end
    end

    # Sabotage: RequiredEncryptionContext.get_decryption_materials/2 setting
    # the required set to the underlying CMM's set alone (dropping the union
    # with its configured keys) turns this test red.
    test "decrypts through the required-context CMM, buffered and streaming", %{keyring: keyring} do
      client = required_client(keyring)

      for {name, _suite} <- suites() do
        ciphertext = fixture(@pre_fix_dir, "required-context-#{name}.bin")

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(client, ciphertext, encryption_context: @context)

        assert stream_decrypt(ciphertext, client, @context) == @fixture_plaintext
      end
    end

    test "decrypts with only the required keys reproduced", %{keyring: keyring} do
      ciphertext = fixture(@pre_fix_dir, "required-context-0478.bin")
      reproduced = Map.take(@context, @required)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(required_client(keyring), ciphertext,
                 encryption_context: reproduced
               )
    end

    test "refuses a reproduced value that differs from the stored one, before any unwrap",
         %{keyring: keyring} do
      ciphertext = fixture(@pre_fix_dir, "required-context-0478.bin")
      wrong = Map.put(@context, "required-a", "other-value")

      assert {:error, {:encryption_context_mismatch, "required-a"}} =
               Client.decrypt(required_client(keyring), ciphertext, encryption_context: wrong)

      assert {:error, {:encryption_context_mismatch, "required-a"}} =
               Client.decrypt(default_client(keyring), ciphertext, encryption_context: wrong)
    end

    # Sabotage: removing the stored-context retry in
    # Client.decryption_materials_for_header/3 turns this test red.
    test "still decrypts when the caller passes a key the message never carried",
         %{keyring: keyring} do
      for {name, _suite} <- suites() do
        ciphertext = fixture(@pre_fix_dir, "required-context-#{name}.bin")
        extra = Map.put(@context, "never-carried", "advisory")

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(required_client(keyring), ciphertext, encryption_context: extra)

        assert stream_decrypt(ciphertext, required_client(keyring), extra) == @fixture_plaintext
      end
    end

    test "a signed message stores the uncompressed verification key and still decrypts",
         %{keyring: keyring} do
      ciphertext = fixture(@pre_fix_dir, "signed-0578.bin")
      stored = stored_context(ciphertext)

      assert <<0x04, _coordinates::binary-size(96)>> = Base.decode64!(stored[@public_key])

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(default_client(keyring), ciphertext,
                 encryption_context: %{"stored-a" => "value-s"}
               )

      assert stream_decrypt(ciphertext, default_client(keyring), %{}) == @fixture_plaintext
    end
  end

  describe "a message in the specification's form (required keys not stored)" do
    # Sabotage: Cmm.Default.get_decryption_materials/2 unwrapping under the
    # stored context only (never appending the reproduced pairs first)
    # turns this test red.
    test "written by another SDK, decrypts with or without the required-context CMM",
         %{keyring: keyring} do
      for {name, _suite} <- suites() do
        ciphertext = fixture(@conforming_dir, "required-context-#{name}.bin")
        stored = stored_context(ciphertext)

        refute Map.has_key?(stored, "required-a")
        refute Map.has_key?(stored, "required-b")

        for client <- [required_client(keyring), default_client(keyring)] do
          assert {:ok, %{plaintext: @fixture_plaintext}} =
                   Client.decrypt(client, ciphertext, encryption_context: @context)

          assert stream_decrypt(ciphertext, client, @context) == @fixture_plaintext
        end
      end
    end

    test "written by this SDK, a plain default-CMM reader that reproduces the keys decrypts",
         %{keyring: keyring} do
      for {_name, suite} <- suites() do
        ciphertext = encrypt(required_client(keyring), suite)

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(default_client(keyring), ciphertext, encryption_context: @context)
      end
    end

    test "a wrong value for a required key fails the unwrap", %{keyring: keyring} do
      ciphertext =
        encrypt(required_client(keyring), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key())

      wrong = Map.put(@context, "required-a", "other-value")

      for client <- [required_client(keyring), default_client(keyring)] do
        assert {:error, _reason} = Client.decrypt(client, ciphertext, encryption_context: wrong)
      end
    end

    test "a reader that does not reproduce a required key cannot decrypt", %{keyring: keyring} do
      ciphertext =
        encrypt(required_client(keyring), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key())

      partial = Map.delete(@context, "required-b")

      assert {:error, {:missing_required_encryption_context_keys, ["required-b"]}} =
               Client.decrypt(required_client(keyring), ciphertext, encryption_context: partial)

      assert {:error, _reason} =
               Client.decrypt(default_client(keyring), ciphertext, encryption_context: partial)
    end
  end

  describe "a warm decryption cache" do
    setup %{keyring: keyring} do
      {:ok, cache} = LocalCache.start_link([])
      partition_id = :crypto.strong_rand_bytes(16)

      # A second Caching CMM on the same cache and partition whose keyring
      # holds another key: it can only succeed by a cache hit, and a
      # request that misses the cache fails its cold unwrap.
      {:ok, other_keyring} =
        RawAes.new(
          "fixture-ns",
          "fixture-wrapping-key",
          :crypto.strong_rand_bytes(32),
          :aes_256_gcm
        )

      cached = fn kr ->
        Client.new(Caching.new(Default.new(kr), cache, max_age: 300, partition_id: partition_id))
      end

      ciphertext =
        encrypt(required_client(keyring), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key())

      {:ok, warm: cached.(keyring), hit_only: cached.(other_keyring), ciphertext: ciphertext}
    end

    # Sabotage: serving every decryption cache hit (bound_context_agrees?/2
    # always true) turns this test red: the wrong value gets plaintext.
    test "does not serve a second read claiming a different value for a key the header does not store",
         ctx do
      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.warm, ctx.ciphertext, encryption_context: @context)

      wrong = Map.put(@context, "required-a", "other-value")

      assert {:error, _cold_read_failed} =
               Client.decrypt(ctx.hit_only, ctx.ciphertext, encryption_context: wrong)
    end

    test "does not serve a second read that omits a bound key the header does not store", ctx do
      assert {:ok, _first_read} =
               Client.decrypt(ctx.warm, ctx.ciphertext, encryption_context: @context)

      assert {:error, _cold_read_failed} =
               Client.decrypt(ctx.hit_only, ctx.ciphertext,
                 encryption_context: Map.delete(@context, "required-a")
               )
    end

    test "refuses a second read that disagrees with a stored key", ctx do
      assert {:ok, _first_read} =
               Client.decrypt(ctx.warm, ctx.ciphertext, encryption_context: @context)

      assert {:error, {:encryption_context_mismatch, "stored-a"}} =
               Client.decrypt(ctx.hit_only, ctx.ciphertext,
                 encryption_context: Map.put(@context, "stored-a", "other-value")
               )
    end

    test "serves a second read with the right values from the cache", ctx do
      assert {:ok, _first_read} =
               Client.decrypt(ctx.warm, ctx.ciphertext, encryption_context: @context)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.hit_only, ctx.ciphertext, encryption_context: @context)

      # Reproduced pairs that differ from the ones the entry bound are not
      # what a cold read of this request would produce: no hit.
      assert {:error, _cold_read_failed} =
               Client.decrypt(ctx.hit_only, ctx.ciphertext,
                 encryption_context: Map.put(@context, "never-carried", "advisory")
               )
    end
  end

  describe "a cache partition shared by a default and a required-context Caching CMM" do
    setup %{keyring: keyring} do
      {:ok, cache} = LocalCache.start_link([])
      partition_id = :crypto.strong_rand_bytes(16)

      # A keyring holding another key: a Caching CMM over it can only
      # succeed by a cache hit, and a request that misses the cache fails
      # its cold unwrap (or is refused before it).
      {:ok, other_keyring} =
        RawAes.new(
          "fixture-ns",
          "fixture-wrapping-key",
          :crypto.strong_rand_bytes(32),
          :aes_256_gcm
        )

      on_partition = fn underlying ->
        Client.new(Caching.new(underlying, cache, max_age: 300, partition_id: partition_id))
      end

      {:ok, inner_cache} = LocalCache.start_link([])

      # A Caching CMM over a Caching CMM over the required-context CMM: the
      # outer one reads the required keys through the nested one.
      nested =
        Client.new(
          Caching.new(
            Caching.new(
              RequiredEncryptionContext.new_with_keyring(@required, keyring),
              inner_cache,
              max_age: 300
            ),
            cache,
            max_age: 300,
            partition_id: partition_id
          )
        )

      {:ok,
       default_side: on_partition.(Default.new(keyring)),
       required_side:
         on_partition.(RequiredEncryptionContext.new_with_keyring(@required, keyring)),
       required_hit_only:
         on_partition.(RequiredEncryptionContext.new_with_keyring(@required, other_keyring)),
       nested_required_side: nested}
    end

    # Sabotage: leaving the underlying CMM chain out of the cache identity
    # (Caching's cmm_chain_identity/1 answering the same term for every
    # chain) turns this test red: the omitting read is served the default
    # side's entry and decrypts.
    test "refuses a read omitting a required key with the missing-keys reason, after a default-side read filled the entry",
         ctx do
      # Written without required keys: every pair is stored in the header.
      ciphertext =
        encrypt(
          default_client(ctx.keyring),
          AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()
        )

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.default_side, ciphertext, encryption_context: %{})

      assert {:error, {:missing_required_encryption_context_keys, ["required-a"]}} =
               Client.decrypt(ctx.required_side, ciphertext,
                 encryption_context: Map.delete(@context, "required-a")
               )

      assert {:error, {:missing_required_encryption_context_keys, @required}} =
               Client.decrypt(ctx.required_side, ciphertext, encryption_context: %{})
    end

    # Sabotage: the same mutation turns this test red: the omitting read
    # is served the entry the failed default-side read left and fails
    # header authentication instead.
    test "refuses with the missing-keys reason, not a header-authentication failure, for a message written before 1.1.0",
         ctx do
      ciphertext = fixture(@pre_fix_dir, "required-context-0478.bin")

      # The default CMM cannot read this form (the required keys are the
      # tail of its header-authentication AAD), but its read still left an
      # entry in the partition.
      assert {:error, :header_authentication_failed} =
               Client.decrypt(ctx.default_side, ciphertext, encryption_context: %{})

      assert {:error, {:missing_required_encryption_context_keys, ["required-b"]}} =
               Client.decrypt(ctx.required_side, ciphertext,
                 encryption_context: Map.delete(@context, "required-b")
               )
    end

    # Sabotage: not reading the chain through a nested Caching CMM
    # (Caching's cmm_chain_identity/1 answering the default CMM's term for
    # it) turns this test red: the omitting read is served the default
    # side's entry.
    test "reads the required keys through a nested Caching CMM", ctx do
      ciphertext =
        encrypt(
          default_client(ctx.keyring),
          AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()
        )

      assert {:ok, _first_read} =
               Client.decrypt(ctx.default_side, ciphertext, encryption_context: %{})

      assert {:error, {:missing_required_encryption_context_keys, ["required-a"]}} =
               Client.decrypt(ctx.nested_required_side, ciphertext,
                 encryption_context: Map.delete(@context, "required-a")
               )
    end

    # A read that reproduces every required key answers as a cold read
    # through the required-context CMM does, after a default-side read
    # filled the partition: the two Caching CMMs are configured
    # differently, so their cache identities differ and the read misses.
    #
    # Sabotage: leaving the underlying CMM chain out of the cache identity
    # (Caching's cmm_chain_identity/1 answering the same term for every chain)
    # turns this test red: the read is served the default side's entry,
    # whose required set is empty, and fails header authentication.
    test "decrypts a message written before 1.1.0 as a cold read does", ctx do
      ciphertext = fixture(@pre_fix_dir, "required-context-0478.bin")

      assert {:error, :header_authentication_failed} =
               Client.decrypt(ctx.default_side, ciphertext, encryption_context: %{})

      cold =
        Client.decrypt(required_client(ctx.keyring), ciphertext, encryption_context: @context)

      assert {:ok, %{plaintext: @fixture_plaintext}} = cold

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.required_side, ciphertext, encryption_context: @context)
    end

    # Sabotage: the same mutation turns this test red: the read is served
    # the default side's entry and decrypts a message whose writer stored
    # every required key, which a cold read refuses.
    test "refuses a message written without required keys as a cold read does", ctx do
      # Written without required keys: every pair is stored in the header.
      ciphertext =
        encrypt(
          default_client(ctx.keyring),
          AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()
        )

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.default_side, ciphertext, encryption_context: %{})

      cold =
        Client.decrypt(required_client(ctx.keyring), ciphertext, encryption_context: @context)

      assert {:error, :header_authentication_failed} = cold

      assert Client.decrypt(ctx.required_side, ciphertext, encryption_context: @context) == cold

      assert_raise RuntimeError, ~r/header_authentication_failed/, fn ->
        stream_decrypt(ciphertext, ctx.required_side, @context)
      end
    end

    # Sabotage: refusing every hit when the reading CMM configures required
    # keys turns this test red: the second read misses and fails its cold
    # unwrap.
    test "still serves a read that reproduces every required key from the cache", ctx do
      ciphertext =
        encrypt(required_client(ctx.keyring), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key())

      assert {:ok, _first_read} =
               Client.decrypt(ctx.required_side, ciphertext, encryption_context: @context)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.required_hit_only, ciphertext, encryption_context: @context)
    end
  end

  describe "a keyring that does not bind the encryption context (raw RSA)" do
    setup do
      {:ok, rsa: rsa_keyring()}
    end

    # Sabotage: removing the stored-context retry in
    # Client.decryption_materials_for_header/3 turns this test red
    # ({:error, :header_authentication_failed}).
    test "a message with no required keys reads with a key it never carried, buffered and streaming",
         %{rsa: rsa} do
      client = default_client(rsa)

      ciphertext =
        encrypt(client, AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key(), %{"a" => "1"})

      extra = %{"a" => "1", "extra" => "advisory"}

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(client, ciphertext, encryption_context: extra)

      assert stream_decrypt(ciphertext, client, extra) == @fixture_plaintext
    end

    # Sabotage: the same retry removal turns this test red.
    test "a message in the form before 1.1.0 reads with a key it never carried, buffered and streaming",
         %{rsa: rsa} do
      ciphertext =
        old_form(
          encrypt(required_client(rsa), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()),
          rsa
        )

      assert Map.take(stored_context(ciphertext), Map.keys(@context)) == @context

      extra = Map.put(@context, "extra", "advisory")

      for reproduced <- [@context, extra] do
        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(required_client(rsa), ciphertext, encryption_context: reproduced)

        assert stream_decrypt(ciphertext, required_client(rsa), reproduced) == @fixture_plaintext
      end
    end

    test "a message in the form before 1.1.0 refuses a different value for a stored key",
         %{rsa: rsa} do
      ciphertext =
        old_form(
          encrypt(required_client(rsa), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()),
          rsa
        )

      wrong = @context |> Map.put("required-a", "other-value") |> Map.put("extra", "advisory")

      assert {:error, {:encryption_context_mismatch, "required-a"}} =
               Client.decrypt(required_client(rsa), ciphertext, encryption_context: wrong)
    end
  end

  describe "a wrong value for a key the writer bound but did not store" do
    # The retry never turns a wrong value into plaintext: on a keyring that
    # does not bind the context, header authentication is what refuses it.
    # Sabotage: HeaderAuth.verify_header_auth_tag/4 returning :ok without
    # checking the tag turns this test red on the raw RSA rows.
    test "fails on raw AES, raw RSA and a multi-keyring with an RSA child, buffered and streaming" do
      {:ok, aes} = RawAes.new("fixture-ns", "fixture-wrapping-key", @fixture_key, :aes_256_gcm)
      rsa = rsa_keyring()
      {:ok, writer_multi} = Multi.new(generator: aes, children: [rsa])
      {:ok, reader_multi} = Multi.new(children: [rsa])

      wrong = Map.put(@context, "required-a", "other-value")
      wrong_with_extra = Map.put(wrong, "extra", "advisory")

      for {writer, reader} <- [{aes, aes}, {rsa, rsa}, {writer_multi, reader_multi}],
          {_name, suite} <- suites() do
        ciphertext = encrypt(required_client(writer), suite)

        for client <- [required_client(reader), default_client(reader)],
            reproduced <- [wrong, wrong_with_extra, Map.delete(@context, "required-a")] do
          assert {:error, _reason} =
                   Client.decrypt(client, ciphertext, encryption_context: reproduced)

          assert_raise RuntimeError, fn -> stream_decrypt(ciphertext, client, reproduced) end
        end

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(required_client(reader), ciphertext, encryption_context: @context)
      end
    end
  end

  describe "a warm cache over the required-context CMM, message written before 1.1.0" do
    # Sabotage: bound_context_agrees?/2 dropping the condition that every
    # key in the entry's required set is reproduced turns this test red: a
    # reader that omits a stored required key gets the cached materials.
    test "a reader that omits a stored required key is refused cold and warm", %{keyring: keyring} do
      {:ok, cache} = LocalCache.start_link([])

      client =
        Client.new(
          Caching.new(RequiredEncryptionContext.new_with_keyring(@required, keyring), cache,
            max_age: 300
          )
        )

      ciphertext = fixture(@pre_fix_dir, "required-context-0478.bin")
      omitting = Map.delete(@context, "required-a")

      assert {:error, {:missing_required_encryption_context_keys, ["required-a"]}} =
               Client.decrypt(client, ciphertext, encryption_context: omitting)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(client, ciphertext, encryption_context: @context)

      assert {:error, {:missing_required_encryption_context_keys, ["required-a"]}} =
               Client.decrypt(client, ciphertext, encryption_context: omitting)

      assert {:error, {:missing_required_encryption_context_keys, _keys}} =
               Client.decrypt(client, ciphertext, encryption_context: %{})

      # The correct reader is still served after the refusals.
      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(client, ciphertext, encryption_context: @context)

      assert stream_decrypt(ciphertext, client, @context) == @fixture_plaintext
    end
  end

  describe "a failed read that populated the cache (raw RSA)" do
    setup do
      rsa = rsa_keyring()
      {:ok, cache} = LocalCache.start_link([])
      client = Client.new(Caching.new(Default.new(rsa), cache, max_age: 300))

      ciphertext =
        encrypt(required_client(rsa), AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key())

      {:ok, client: client, ciphertext: ciphertext}
    end

    # Sabotage: refusing a hit whose bound context disagrees, instead of
    # falling through to the cache-miss path, turns this test red.
    test "a wrong-value read first does not make the correct reader fail", ctx do
      wrong = Map.put(@context, "required-a", "other-value")

      assert {:error, _reason} =
               Client.decrypt(ctx.client, ctx.ciphertext, encryption_context: wrong)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.client, ctx.ciphertext, encryption_context: @context)
    end

    # Sabotage: the same refusal instead of the fall-through turns this test red.
    test "an extra-key read first does not make the correct reader fail", ctx do
      extra = Map.put(@context, "extra", "advisory")

      assert {:error, _reason} =
               Client.decrypt(ctx.client, ctx.ciphertext, encryption_context: extra)

      assert {:ok, %{plaintext: @fixture_plaintext}} =
               Client.decrypt(ctx.client, ctx.ciphertext, encryption_context: @context)
    end
  end

  describe "the verification key a signed message stores" do
    # Sabotage: encode_public_key/1 writing the uncompressed point turns
    # this test red.
    test "is the SEC 1 compressed point, and the message decrypts", %{keyring: keyring} do
      suite = AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key_ecdsa_p384()

      for client <- [default_client(keyring), required_client(keyring)],
          ciphertext <- [encrypt(client, suite), stream_encrypt(client, suite)] do
        assert <<prefix, _x::binary-size(48)>> =
                 Base.decode64!(stored_context(ciphertext)[@public_key])

        assert prefix in [0x02, 0x03]

        assert {:ok, %{plaintext: @fixture_plaintext}} =
                 Client.decrypt(client, ciphertext, encryption_context: @context)
      end
    end
  end
end
