@ExtendWith(MockitoExtension.class)
class UserServiceTest {
    @Mock
    private UserRepository userRepository;

    @Mock
    private EntityManager entityManager;

    @InjectMocks
    private UserService userService;

    private User alice;

    @BeforeEach
    void setUp() {
        alice = new User("alice", "$2a$10$hashedvalue", "alice@example.com", "USER", 100.0);
        alice.setId(1L);
    }

    @Test
    void findByUsernameUnsafe_returnsMatchingUsers_viaParameterizedQuery() {
        Query query = mock(Query.class);
        when(entityManager.createNativeQuery(
            "SELECT * FROM users WHERE username = :username", 
            User.class)).thenReturn(query);
        when(query.setParameter("username", "alice")).thenReturn(query);
        when(query.getResultList()).thenReturn(List.of(alice));

        List<User> result = userService.findByUsernameUnsafe("alice");

        assertThat(result).hasSize(1);
        assertThat(result.get(0).getUsername()).isEqualTo("alice");
        verify(query).setParameter("username", "alice");
    }

    @Test
    void loginUnsafe_returnsUser_whenPasswordMatchesHash() {
        PasswordEncoder encoder = mock(PasswordEncoder.class);
        Query query = mock(Query.class);
        when(entityManager.createNativeQuery(
            "SELECT * FROM users WHERE username = :username", 
            User.class)).thenReturn(query);
        when(query.setParameter("username", "alice")).thenReturn(query);
        when(query.getResultList()).thenReturn(List.of(alice));
        when(encoder.matches("correct-password", alice.getPassword())).thenReturn(true);

        User result = userService.loginUnsafe("alice", "correct-password", encoder);

        assertThat(result).isEqualTo(alice);
    }
}
