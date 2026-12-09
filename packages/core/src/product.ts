/**
 * Product anchors resolved for the release channel this build targets.
 *
 * `WARREN_PRODUCT_ENV` picks the channel (`prod` when unset). tsup replaces the
 * identifier with a string literal at build time, so a published bundle carries
 * its channel baked in; when the define is absent (source run through vitest,
 * an unbundled Node script) the same variable is read from the process
 * environment instead. An explicit `baseUrl`/`apiBase` passed by the caller
 * still wins over these defaults.
 */

declare const WARREN_PRODUCT_ENV: string | undefined;

export type ProductChannel = 'prod' | 'beta';

/**
 * API base of each channel. `api.beta` and `api.warrenbrowse.com` resolve to
 * the same box today, so a wrong binding stays invisible until production
 * splits off and silently steals the client.
 */
export const API_BASE_URL_BY_CHANNEL: Readonly<Record<ProductChannel, string>> = Object.freeze({
  prod: 'https://api.warrenbrowse.com',
  beta: 'https://api.beta.warrenbrowse.com',
});

/** Throws rather than falling back to prod: a typo must not ship as prod. */
export function resolveProductChannel(value: string | undefined | null): ProductChannel {
  const raw = (value ?? '').trim();
  if (raw === '' || raw === 'prod') return 'prod';
  if (raw === 'beta') return 'beta';
  throw new Error(`WARREN_PRODUCT_ENV must be prod or beta (or unset for prod), got: ${raw}`);
}

function selector(): string | undefined {
  if (typeof WARREN_PRODUCT_ENV === 'string') return WARREN_PRODUCT_ENV;
  return typeof process === 'undefined' ? undefined : process.env?.WARREN_PRODUCT_ENV;
}

/** The channel this build targets. */
export const productChannel: ProductChannel = resolveProductChannel(selector());

/** Compiled default API base URL, the one every consumer falls back to. */
export const apiBaseUrl: string = API_BASE_URL_BY_CHANNEL[productChannel];

/**
 * The keys that sign the exit list (`/v1/exits`, `/v2/exits`) and the
 * multi-hop directory envelope, per channel, as a set: a signature by any key
 * of the set verifies, which is how a rotation runs (the next key joins the set
 * in a release, the stack switches once that release is out, the old key leaves
 * in a later release). A mirror of warren-contract `product.rs`
 * `Environment::server_pubkeys_hex`; the helper's tests hold this file to it.
 * An empty set is an anchor the contract has not provisioned (prod until its
 * key exists): it verifies nothing, and never borrows another channel's keys.
 */
export const SERVER_PUBKEYS_HEX_BY_CHANNEL: Readonly<Record<ProductChannel, readonly string[]>> =
  Object.freeze({
    prod: Object.freeze([]),
    beta: Object.freeze(['4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e']),
  });

/**
 * The offline roots the multi-hop directory's operational certificate must
 * chain to, per channel, with the same set and rotation rules. A mirror of
 * warren-contract `Environment::multihop_root_pubkeys_hex`, held to it the
 * same way.
 */
export const MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL: Readonly<
  Record<ProductChannel, readonly string[]>
> = Object.freeze({
  prod: Object.freeze([]),
  beta: Object.freeze(['33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08']),
});

/** The anchors of the contract's typed table (plan rule R5). */
export type AnchorName = 'server' | 'multihopRoot';

/** Which routes a key serves: the routes signed by a set, or the frozen ones. */
export type AnchorKeyStatus = 'current' | 'legacy';

/** What a key signs for its holder. */
export type AnchorKeyPurpose = 'objects' | 'succession_only';

/**
 * The signature suite of a key, named by its role in the engine's registry
 * (warrenguard-suite `SigAlg`): the frozen formats of the legacy routes, the
 * suite every anchor signs its objects under, and the hash-based suite an
 * operator anchor keeps for succession. A role names a suite so this table
 * never spells an algorithm (plan rule R11).
 */
export type SigSuiteRole = 'FROZEN_FORMATS' | 'ANCHOR' | 'OPERATOR_HASH_ANCHOR';

const SIG_SUITE_ROLES: readonly string[] = ['FROZEN_FORMATS', 'ANCHOR', 'OPERATOR_HASH_ANCHOR'];

/** One key of an anchor, as warren-contract `AnchorKeyEntry` holds it. */
export interface AnchorKey {
  readonly status: AnchorKeyStatus;
  readonly purpose: AnchorKeyPurpose;
  /** The signature suite, by its role. */
  readonly suite: SigSuiteRole;
  /** The encoded public key, lowercase hex. */
  readonly publicKeyHex: string;
}

/**
 * The typed anchor table of each channel, one row per key in the layout of
 * warren-contract `src/anchors/<env>/<anchor>.keys` with the suite named by
 * its role: `<status> <purpose> <suite role> <public key hex>`. The helper's
 * tests hold every row to the contract table, so a key added or retired there
 * fails here until this table follows. The `current` keys sign the documents
 * of the routes whose signature is a set (`/v3`); this SDK verifies the frozen
 * routes, under the `legacy` keys mirrored in the two sets above.
 */
export const ANCHOR_KEY_ROWS_BY_CHANNEL: Readonly<
  Record<ProductChannel, Readonly<Record<AnchorName, readonly string[]>>>
> = Object.freeze({
  prod: Object.freeze({ server: Object.freeze([]), multihopRoot: Object.freeze([]) }),
  beta: Object.freeze({
    server: Object.freeze([
      'legacy objects FROZEN_FORMATS 4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e',
      'current objects ANCHOR 4b22095569ce38b476dbffe3b669b92cb10dd01e81863a8c247644d986005faec694cdefed260f3488064dc1d61fc49a312fd93287b165897dcd13ea6b2f12f0a6b10879471b9ed1acce647a7001e5776ebb6e5f9388256aadd5e1ec401159a376c784879d25743fae2168dc7ef6431505c1057f9210fa86e1de33b5b7e29478235d84d0b1588c89daf12b008bd198c399bbf044df186596401f5e58457325ebc4d5643f073ce2a69f9fa4f89872b910c7d9b6cf9f23b02e0fb3c7a64e1cfc28017771a77930a43a1de84386f9f8473a68102a08f1a3a7f9550afd673dfea6627f4a81fc86f414ff473cdd4b2ad8a632d0e289cb131ca00c04a7025c53cebf1253e302e3c78f8d77ad0409edb76d1fd2a1945b1846d92515d10a6879b03090fda50db7d659348e2606a51c61a9c268a382614bddea8e8da5de944b6b6c2874eac3459c0a48991476bc24a0efdf050dd137937dbeb44bc363392bdc0a6c7ded4bba021c848842da2c22d610f5a710f37bb1d1d609f823b4f3d8aaf4639c49bdacd30982dda7b2e14e28f3e6cbacc32fafbcc014d2e770f7833c29c0ec66d9032f14c9055939b2fb5774c45b942a21a0eda01b8b35905ccd9bfd079acf63166ba003b14c0a803049e8e9b16ab2edc825c2d1b507ac36c9f9b46cfbf5e1eeeb0d1674a4cb6a5ecd1d02ce331db77e223ee54e5aee2bb709968e59430335309c6018ea91cdb7cc9c606e46b87613560092f5743ea1bf1120e62da494b5f82d9e50f5992986845bc9c0b0bd4ee1d1056b3cd2b9c63790dc27dc375e1911648e8db50ad217d5a87cbd9f57b63a39be729170fc4c7bbdd5750506ee21d4ae706a1ff700fd9a995470224f627c9df9a6a841bda0e5b4894e0a31219e3dfd1b00bb31c709cbf2ea748fefd9eeed18a57b535d5228c8d766198b1c7573ce8cd8e2f50cc33750c3c900644d23917e32f771f355553c78c0f8e0ab88090fd70f7ff07475bb790309f701b5fff1107361b59b0f940a1861c3459576177d8ae382494b5db8215afa224a1fd4bd62117652cb5bd795dc8a675e56716c4eb814267faba8554afdedfac7caefcc2f0bc8ad1da062b8095f304530a9eb58c49cfa5dbd7b8f2a2b479b529659be24f5721cc33ec559e8f9a14b9b2bf7278d4b920d94952080975b95c5ce97156bcd8c3ec2e385b7f14a9cdbae04453f69c840df38178040502cbe083668392c70c7abe1477a6e82d0beb19581ed31fe2ea9c357dec31680f7edbcb12649ec5e4486aba7d3efc0a7224ecd2be4e13cd0582b9eda64d02db6df430ca2404a0773834c08e057c353f812ac658c16693f48c44889d043f290e3524ece393a0d280fffc32e1d038ca626245af79490dc79f3b37ab110f52cb5e3e4fbeac6e4e241c47f91e9246ae5b2d1d3bb2ccbf8bab4ee3d24ca6174c62eaa301e356d0eb91ce723a86131346e7fcbba574ed36a2fb94e9795df1159975bc61d74064602547117c994ec15720b026aceb16b5d1677372fdc5134ce525d5e3a96f4c6019ab4e9cf4a733813aa1fa6dbe62a72df28d049f7c0fc89d72e6c203861e2573847dfa193e1fe313da236c720888cc0b61ac56e68980f694f308910d7df09ac634ba1395f719109917922717f930e609e65dcfeeeae9e1be992b3b7257e5ec81d282b442657383acaa2aef929700ffd199e34daa00236d055efc988b9e2274ecdae0dcee9f0bb81281f1c9bcd5ee5d45eb63f0380db980319c01c6b0cb33e1422f0a1401f99a188cab9c595a43dcdc1bdb7b9155672a0e27925391c86362be8d687f9ae724ba26974f08850aa4a98db7b50f6e5f6eab43c143e8299a0d39062348ac168ae94872c0db25e9ae5d8c9dea1e2d6c9ff802f80d76f12dfadda4e9525eda1e54e8f4816a2f3b668066e21a9776679e649c16ca0957fc34d50c4d8e180c5c6a87eafada0013ac550a9c51a2228b1ddf7d31252b2b534b668751c9be5f76b58961e2e1fdc45a771e34c5dc85655f1f42f32f697e1cb537ad7ddacdf8e674dc2c3fca65b4feef83c452f7ae9d6e10ac3bce9c4804394948163e663cac8ee99f2b5fdd0c954ff59f060935580d3cf3ecfa88d205bfb597dc60ad6cd1230f406c26fac877685544bfb1dd87e6336cf25aef23a4f73e329be4aec75bb7a564156663d85c554259fbddc75d9c0c5e46d78ffa082133722c917ee998a4062daafcd01159e618eae585c114339c9c0f1467fc931cecc4921904e2e67d43047bea07a46ba4c31497606499bc0a56921c80086c0ed202fefa4dc1741525c55ad8bc990b1812c18fba5a3095586a0cbb55ff92b7ef4b30decf0feb257122fbc5bfc615ed041e92cc9c0b118065bdc65a6d35afa90ac525aa08e4a6032aa8dfda4b78b264a21f29cf7a46829266547beef70340f4bef42264a97ea8fc48f93ced28ab7f936e9b2ddbe85cf876750034f14cb7b2ca7e9f14c09613a3d7b03da6d17f934f4fdcef662a27e432749094ff2b88ca849124973fda1572f451bc05f14dcee08d6a47194fc21ff7317bec6af7406785407541f1126afb461330ccbfebcbc9659cf9f88a14117b33b6f8a78660904117e57859ecd55cf3a001570a695d66fbb11d2d994892a33b78565840890f7c37ec01e3e546fa9fae76dd72b58e92e3d57cf2b8a7a1232b0b5c1deb1d9378a50f3743f3a8183442018baed8b9f937b11546363c1a557da6427bdeb55a1d4c7ee05af7832d1fc62c8a7aaff862716845c8f25840c1fe7876c686d20bcd7ce9ef1af16372e921f42cd7b79ec6670f293a7988295581f8b98ef4024ed4ad510b22f261022f8d961566d897737c4067aa66bec0944f1c950795211e81eadd18cb7c29de0400df1c8c9c62b454ba3feb1a767aecb4d5b4218e335c00e06f27fe08e97d1bfa3a86775cdec3cc1eff3d203edf42eab576eef4aaff110d9a9f8ce0c3ce1a26e780d50a50a9766318da92d9bcd6177d1580f210cd35e6531182234c45273ab7a0fa8e5d8c76202af6c68e1ad7e7d13295d7a248a19b800d0e9f83b725728615898656117c5ec8f9e82d7318db8fe2b6856463b5bc7c5f9a285f8a13986866f637a5321218471f2951c4110133f2b092094855dc09a33dfbadd984731dfca6e1ac81c5588dd30806f33bffafbc89e18a1652f4bfc17564cad92d8112d6901b6a18fd3f341c8a0b6d5c44652d55457ab4b35e9364125e83de235843d5e90ad219fda773b98dbf68a1210bb2264b13b33034d1360fc12390185f19b6b9b10c75e62d9b35eeaa36638d1a60d379cad2c428bd07b7633a5fb491021a3aedadeec0395ff9aee63c6c5d489329b7445569b885dd5d78d99bf1ecb244847e492257d220ff3b645f4255de3f4f9a349701c7b6c24d7e80416b5a6fc14190b1f04fb53b42d6b254813d41dbd98cf3b20e5c6b7905079d9f97219f184d842bc9817332fbc4941fac4204964658b3625eb620a237231e59b7378699896930ec57c4d81442f5d96c42bf63c55852913917ae7ee2a88562558c609153fe5bf2222ac14491063d88d0532db7c88d3eeb465aa3caf62d6cedb74ba5733b1e6831ef7e68884e1b760e40e1187ae5ca6d5a752f74e2163a2c1fb1f87e7b4823505678ee8896ff55a4497983e9c4f46e8dfceb3c580b951fab04b0439185ad70571b32f05a8830c0f8e009eaa8060d4b3774bbabd41177cd7023fb4c61612d2802f6933cab784d032ffba7eeb297adede5989be25d8b0f4d74b013b2e52833f46dedcda605d15d16af2fd575f1f060696dd41cc36ceaff8469e4c05',
      'current succession_only OPERATOR_HASH_ANCHOR fb79dbab58bc18d90b3c94337aa9a6e772c0d2005095b9f415486d22a811c2f75202f4bdc97262e54bab51e28eb9ee17bcf407121e871cc430a29a3e3ef3d5d0',
    ]),
    multihopRoot: Object.freeze([
      'legacy objects FROZEN_FORMATS 33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08',
      'current objects ANCHOR 9ed28b3efc939385a42cfbcde1ff860fbd3f04e31e14d53ac100bc7638eff3728995bf2cc9ce452a0ebe138b617b2ea76ef9f57657b89e47cc0a4a62ac7963fef5d476912ce43dcc9a7f51f695ee575d66c14af972b8b1856775f5d24145fab2b053c7d8b19f189c049432471b3e38c02f9456d08c9215607e1fcf76c6bc4814af9c6f9dbaa012f528e70cca5c14c2ef2bb7af37f0a4f014347aacc87e0279b34230d5b62e04798f877ef8df6fdc6af443d9253696d71389acf39247a0f46863070b9eebd88f040645f7ef79b02242ad7df45f0dd54107c27356990ebfbad1a6b75ad3cefd9494c34246ee13c09a86b33c8124f454290b2993e7690c047efe9c496f41a4527793c947d9d6fdcf708d52e94024bb2077001545feb8edb32e67b922dec43c004babe6432fbffb9560963325e82a280c324316cfaace790f85312b7e44f9bb851675182b08eef8673010e3478c83e109ab3da1a9bcb294c62395ff8c490cf9043311109220a2202687611a2eb6de1f04df348a6929f2a89430d7226a882da764aee1d0baeace8c86fde60d675fb05527d2a7643517afa77b02b259a8abfc66c70f7d90e0583c2672e74506b3598edc66cd1c6e3fcbd0931734722333eb0afa665636646cbc8450bb79b73c01bf99132a591d101c20ceb15e78492ea815c78930f2869b4ea1f8f78b4c7f5d91b806d740e477df92b1da1646b345ee7aa122ce1b07619703c016327d4bf6645c854ce66905b37980258917d6ae314eb6b8443921b7259ff5d478eeffa0b61b65fabce5feac70048e606d9cecec4f31c8fe0e722cbeadb172b0c79f0b4be5a5ca8107e4497ad00f889b8d452c1964215b9cf9677716c2f2200621618e19efe5ab90f54826fd6c8081508e6cf9ace71c103677264ef09e965508d37fa4cb23ac6cec5979c7cd8d87ac527fe120544100490f1441269cea493b043a80bd1f904472fb6c9852b2c7412f289a85b0b1c1aae6ef5e30f905618391ed7f7777f30058a55375e8ee5bfdd915c049694659bd1443e4adb52cca8919b88f76d107a37ca102888e7f3eed2fb4e91a6ca9937393e85f19d1bee127975197036dc3bc7aaec3c0a97456d41e6b7d173b585fefd1a023addc4a69b64146ea9ac268be3c559e684808e23f4781399e21ba64f7386064f97bd2057bd624694555d1693ce69a1e9bb7da7383db448b6c3a4007c89dd870a428eb319bbf33d27903cc45961227bba653c9ba63224eb7c7fb66f5eb6378ca7bbcd71b4b435e69c5b3000b3113c473cd7ac6d78d95bf216b20f87031a1183b494dda22368fc50e31df21e984b0407768f551b5dc7b9fd71f362756383402399bc1a504da6cb024694f4676b56458a96ebc04defa97e793e63fd93af4b9b2f4b31af70f41d893dcb9209ef7997256397c074042b6b1b8675497ad3e2990d6793052297b999ef834fcfd05cdb1c3ad1b935c35b68af4b8b6401946422b2645338827311a88818eb62e7ff00c50893cae23a7912e93a1aca03fd450e0060026e3df173f43a13fd2f345b021e628e1fe8849688af624a568b9926108e2402ff5f32dc903107dc44761a49b8cadf8a343a63d0b9885b0efcb09a38099cece4554ff3565a8c89dc054e5a0319c18adc4825080473de4f79967c2a5f127bbb3a7bbe2ac85d02ede28d5ecc3e99ec1fe905b25ee18751f07dd8e0dfcf2e86477aea24164a4b1c7740531d1d9c3148f8f328af4ec522948d95ee7e6fb674f4c3806f1e3cecf31a023ec6260f4969fab9843641b865bdbec8a8615a810df72ae9b0c32030bb2c2da536ea89d27089762d5efb9f50bbd6f5768456c8b6089d06955ac6ea87fb0523e2a2b7ce9a3a7ef8c9dd7f2f95af4c8eddd17c6a47c2905ef64ac6a7599070bea02420ece24ab100f56772e2ae0774cabe7eac7a90824e46e79d08e2d675124d6ae7ff925aa0ba5f7da647c774e7c9e3ed70e1c58ed8ba4de5598667a37c8fb526e141bdb7f6241f758c1ab5dcaf12959faca4a5867526bd7905b972a834491b463f0f882c0d7479ce4d2832e3caaaaa7a8b826345a56124482bb4833c7e4df6410d1e14716e5d676e4198b5a8aee11783d768de05724765ccf9c296563582502fb2aa8a195aa748a64f609a64d7c10fb9ca44a112f62e0d4202c0396af80f1466193e7e57fa22c83b13d956121bc15c57bc4d9df9b2d19f95328254f622d001fba1c7f6ff3b34d6289fdb11db9face3bd8049a8f2411ea154390fb72d3f88693bc8b6e723e2094557a569f335ec1e5040bad49a028dc267a78c2efd864f4bebd661ad43e476bdd4a24a574b3a7903f90d66b66d2e6b6a7906b5b6b38b3899f852a00e3a5fe02e686aa87939dcee5805904d997785c8882d101d0606975dd3615b4d8efe0b4948c06d283075be04dc2f2a0507ff93251f414843bc04ec6cc0b4909e9dc768a7377fbf45b6c78f0c9d3c468602fdb7678aa8d0aa27c00580a52bad827a0589a03e87c810547e8a38fba2f6dd0cf939fe3af5c2153e37c9ecd34cfe4d2da21bf8a5f81b2c65d8be42adef9a555c7aad4795080cf914a652518199dba04df521a274f8cb9d6f8626f3014e06cd34dd1961ec5c467e8c5ecc95ac17a53bf43148586c1f9364074c412efefdfbcf01feed3484083c4d54ec27ef12dfacc6a80d1dc62f3348bbae275b45d03996c869033a9f23ec290b7f72259b6f9d3d466318ad9d6af46b6471e1c061222cc09f890523baf1da13ee6fb1661d8264fcda6479098d244f9449414d026f8846a1c6ee3f3826ea00cf658d8460419ac5fa08f573a8ffd3a9271272e3e74d01ff72be690e5f4bb157d59239b92462a759a4755ccf92369cd3e8fce576e94e582e3f201b74f249aed8ca040c8b63bbfaecb50377364aa8be4664367d75b2ed57e09e3fbcaa1759a52a81f70ffac4d6f27011dbeb566554b786e11354288e4da9c4c57ea7128ae478e2a11ca31ee5bc2c748fdd2a9341ba6f4454d3e75ba70a07c17277e485735f39d1d2ef772e812b36ffce6e3043020a7997664fe1736e0fa00e95ca6941923b40312150b9496f86c782615203023f52e5950506de4b38b05940e9732cacd30530a7e7dfb8a33dfa3be8254d69416056b71abd9e292753b7fe3a06a5f45526e1bc8370aabde1acbeeeea3df1374dc0210456b66d3ca3d0e3d370edb98ea0748aba0e542d0257ff5dd455e1c17d949e445b3663901d11a168b457ad050accc58aa883b70931e8b347c17d34b31f30c537a46415bba5e10d30d516708ac1af638ec979809e8cd3efbba342ffa4aac51243bce5aa4cf679f6a97ab58aaf5a22b9e6a0a6fc990630f04af19ba5771b4f3b7d78ea5547047c72b583d5a49c9c36efbd2263c51dd38d87c9dd7079dec17d34b7a1962a25395187b25e971b92f539ae0f5af72ddef1813557285aec28293fb6c7393a752e163492aecf8465e3e7012b1b5c5a1bc2e463a9983b2a3a7f4a9a20fd94d1799df95c9e1301397075b3443798fb0e6096d7f58481e68285b15ad3afe0d3efcf060513ed8616d50010453564f82281d02232acff0b59c8542014e17c1e8679e4c53c1083e955112310e0c38dc247183289ac9f46798b098ebba83af5f7450e86f51a095f425329e7cc058facf289e8b9a61633beb043f81f15fd56e2f4113219613e90259d763c9dd197ec55f9f43f8b08ebf971cecc0effd84bd5a7452af87a51db653aacb76d681ee8ba0da5152cf76cb2247bacb4ab3111a4e015503fa3b682e90e56a926e198e4aad51da7190232f41c1fd6e1c',
      'current succession_only OPERATOR_HASH_ANCHOR 2d3517b2d64e94ce8feae4d0b200b502a1468f53ad4e361112dd03ed55927cd579dc8fab4352bbecbb29490e3c6b88b191639bc1a837e4472d17b66c5ee3eb95',
    ]),
  }),
});

/**
 * The generation of each anchor's key set a build of `channel` ships, as
 * warren-contract `AnchorTable::generation` holds it; the helper's tests hold
 * this table to the contract's. A client that followed the anchor's
 * succession holds a later generation, never a lower one.
 */
export const ANCHOR_GENERATION_BY_CHANNEL: Readonly<
  Record<ProductChannel, Readonly<Record<AnchorName, number>>>
> = Object.freeze({
  prod: Object.freeze({ server: 1, multihopRoot: 1 }),
  beta: Object.freeze({ server: 1, multihopRoot: 1 }),
});

/**
 * The name of each anchor in its subject and its succession route, as
 * warren-contract `Anchor::name` spells it; the helper's tests hold it there.
 */
export const ANCHOR_ROUTE_NAMES: Readonly<Record<AnchorName, string>> = Object.freeze({
  server: 'server',
  multihopRoot: 'multihop_root',
});

/**
 * The subject the succession statements of `anchor` name for `channel`:
 * `warren/<channel>/<anchor>`, as warren-contract `AnchorTable::subject`.
 */
export function anchorSubject(channel: ProductChannel, anchor: AnchorName): string {
  return `warren/${channel}/${ANCHOR_ROUTE_NAMES[anchor]}`;
}

/**
 * The keys of one anchor of `channel`, parsed from its rows.
 * @throws {Error} on a malformed row, which the tests make unreachable.
 */
export function anchorKeysFor(channel: ProductChannel, anchor: AnchorName): readonly AnchorKey[] {
  return ANCHOR_KEY_ROWS_BY_CHANNEL[channel][anchor].map((row) => {
    const [status, purpose, suite, publicKeyHex, ...rest] = row.split(' ');
    if (
      (status !== 'current' && status !== 'legacy') ||
      (purpose !== 'objects' && purpose !== 'succession_only') ||
      suite === undefined ||
      !SIG_SUITE_ROLES.includes(suite) ||
      publicKeyHex === undefined ||
      !/^([0-9a-f]{2})+$/.test(publicKeyHex) ||
      rest.length > 0
    ) {
      throw new Error(`malformed ${channel} ${anchor} anchor row`);
    }
    return Object.freeze({ status, purpose, suite: suite as SigSuiteRole, publicKeyHex });
  });
}

/** The server keys of the channel this build targets (empty: none trusted). */
export const SERVER_PUBKEYS_HEX: readonly string[] = SERVER_PUBKEYS_HEX_BY_CHANNEL[productChannel];

/** The multi-hop roots of the channel this build targets (empty: none trusted). */
export const MULTIHOP_ROOT_PUBKEYS_HEX: readonly string[] =
  MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[productChannel];

/**
 * A trust anchor the contract has not provisioned for a channel. A caller
 * refuses what it would have verified: an empty pin list handed to the engine
 * would mean "trust the first key met", and another channel's key is never a
 * substitute.
 */
export class UnprovisionedAnchorError extends Error {
  constructor(
    readonly channel: ProductChannel,
    readonly anchor: 'server key' | 'multi-hop root',
  ) {
    super(`the ${channel} ${anchor} is not provisioned`);
    this.name = 'UnprovisionedAnchorError';
  }
}

/**
 * The server keys a client of `channel` pins.
 * @throws {UnprovisionedAnchorError} when the channel has none.
 */
export function serverPubkeysFor(channel: ProductChannel): readonly string[] {
  const keys = SERVER_PUBKEYS_HEX_BY_CHANNEL[channel];
  if (keys.length === 0) throw new UnprovisionedAnchorError(channel, 'server key');
  return keys;
}

/**
 * The multi-hop roots a client of `channel` pins.
 * @throws {UnprovisionedAnchorError} when the channel has none.
 */
export function multihopRootPubkeysFor(channel: ProductChannel): readonly string[] {
  const roots = MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[channel];
  if (roots.length === 0) throw new UnprovisionedAnchorError(channel, 'multi-hop root');
  return roots;
}
